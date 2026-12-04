import test from 'node:test';
import assert from 'node:assert/strict';
import { buildKuroWallServer } from '../src/server.ts';
import {
  generateOfflineUnlockCode,
  generateTotp,
  verifyPolicyBundleSignature,
} from '../src/security/crypto.ts';

test('Full KuroWall Core RBAC, 2FA asymmetry, enrollment, shared quotas, and CGNAT detection', async () => {
  const { app, publicKeyPem } = buildKuroWallServer({ jwtSecret: 'test-secret' });

  // 1. Bootstrap Superdev and register Group Admin
  const superRes = await app.inject({
    method: 'POST',
    url: '/auth/bootstrap-superdev',
    payload: { email: 'super@kurowall.dev', password: 'SuperPassword123!' },
  });
  assert.equal(superRes.statusCode, 201);
  const superData = superRes.json();

  const adminRes = await app.inject({
    method: 'POST',
    url: '/auth/register-admin',
    payload: { email: 'parent@family.org', password: 'ParentPassword123!' },
  });
  assert.equal(adminRes.statusCode, 201);
  const adminData = adminRes.json();

  // 2. Login both with TOTP enabled
  const superLogin = await app.inject({
    method: 'POST',
    url: '/auth/login',
    payload: {
      email: 'super@kurowall.dev',
      password: 'SuperPassword123!',
      totpCode: generateTotp(superData.totpSecretBase32),
    },
  });
  assert.equal(superLogin.statusCode, 200);
  const superToken = superLogin.json().token as string;

  const adminLogin = await app.inject({
    method: 'POST',
    url: '/auth/login',
    payload: {
      email: 'parent@family.org',
      password: 'ParentPassword123!',
      totpCode: generateTotp(adminData.totpSecretBase32),
    },
  });
  assert.equal(adminLogin.statusCode, 200);
  const adminToken = adminLogin.json().token as string;

  // 3. Parent creates Family Group, Member with shared quota, and Rule
  const groupRes = await app.inject({
    method: 'POST',
    url: '/groups',
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { name: 'Ada Family', groupType: 'family' },
  });
  assert.equal(groupRes.statusCode, 201);
  const groupId = groupRes.json().group.id as string;

  const memberRes = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/members`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: {
      displayName: 'Kid One',
      sharedQuotasMinutes: { 'com.roblox.client': 30 },
    },
  });
  assert.equal(memberRes.statusCode, 201);
  const memberId = memberRes.json().member.id as string;

  // Adding a blocking rule requires NO step-up TOTP
  const blockRuleRes = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/rules`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: {
      layer: 'group_baseline',
      ruleType: 'service_pack_block',
      target: 'roblox-embedded',
    },
  });
  assert.equal(blockRuleRes.statusCode, 201);

  // 4. 1-tap Lockdown requires NO step-up TOTP; weakening back to normal DOES require TOTP
  const lockModeRes = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/mode`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { mode: 'bedtime_lockdown' },
  });
  assert.equal(lockModeRes.statusCode, 200);
  assert.equal(lockModeRes.json().activeMode, 'bedtime_lockdown');

  const unlockWithoutTotp = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/mode`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { mode: 'normal' },
  });
  assert.equal(unlockWithoutTotp.statusCode, 403);
  assert.equal(unlockWithoutTotp.json().error, 'STEP_UP_TOTP_REQUIRED');

  const unlockWithTotp = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/mode`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { mode: 'normal', totpCode: generateTotp(adminData.totpSecretBase32) },
  });
  assert.equal(unlockWithTotp.statusCode, 200);

  // 5. "Add to family" invite + two devices for Kid One (shared quota test!)
  const invite1 = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/invites`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { memberId, enrollmentTier: 'strict_mdm' },
  });
  assert.equal(invite1.statusCode, 201);

  const enrollPhone = await app.inject({
    method: 'POST',
    url: '/enroll',
    payload: {
      inviteToken: invite1.json().inviteToken,
      deviceName: 'Kid Android Phone',
      platform: 'android',
    },
  });
  assert.equal(enrollPhone.statusCode, 201);
  const phone = enrollPhone.json();
  assert.equal(verifyPolicyBundleSignature(phone.initialPolicyBundle, publicKeyPem), true);
  assert.ok(phone.initialPolicyBundle.blockedDomains.includes('rbxcdn.com'));

  // Device uploads telemetry
  const telemetryRes = await app.inject({
    method: 'POST',
    url: `/devices/${phone.deviceId}/telemetry`,
    headers: { 'x-device-token': phone.deviceToken },
    payload: {
      platform: 'android',
      enrollmentTier: 'strict_mdm',
      osVersion: '14',
      hardwareModel: 'Pixel 7',
      automaticTimeLocked: true,
      tamperStatus: 'healthy',
      installedApps: [{ packageId: 'com.roblox.client', displayName: 'Roblox' }],
      reportedAtIso: new Date().toISOString(),
    },
  });
  assert.equal(telemetryRes.statusCode, 200);

  // Kid plays 30 mins on Phone -> Tablet also sees com.roblox.client blocked!
  const invite2 = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/invites`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { memberId, enrollmentTier: 'standard' },
  });
  const enrollWin = await app.inject({
    method: 'POST',
    url: '/enroll',
    payload: {
      inviteToken: invite2.json().inviteToken,
      deviceName: 'Kid Windows Laptop',
      platform: 'windows',
    },
  });
  const laptop = enrollWin.json();

  await app.inject({
    method: 'POST',
    url: `/devices/${phone.deviceId}/quota-usage`,
    headers: { 'x-device-token': phone.deviceToken },
    payload: { target: 'com.roblox.client', usedMinutesDelta: 30 },
  });

  const laptopPolicy = await app.inject({
    method: 'GET',
    url: `/devices/${laptop.deviceId}/policy`,
    headers: { 'x-device-token': laptop.deviceToken },
  });
  assert.ok(laptopPolicy.json().policyBundle.blockedAppIds.includes('com.roblox.client'));

  // 6. Ask Admin to Unlock + Step-up TOTP approval
  const askRes = await app.inject({
    method: 'POST',
    url: `/devices/${phone.deviceId}/unlock-requests`,
    headers: { 'x-device-token': phone.deviceToken },
    payload: { target: 'roblox-embedded', reason: 'Finished homework' },
  });
  assert.equal(askRes.statusCode, 201);
  const requestId = askRes.json().unlockRequest.id as string;

  const approveFail = await app.inject({
    method: 'POST',
    url: `/unlock-requests/${requestId}/resolve`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { decision: 'approved', grantedMinutes: 30 },
  });
  assert.equal(approveFail.statusCode, 403);

  const approveOk = await app.inject({
    method: 'POST',
    url: `/unlock-requests/${requestId}/resolve`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: {
      decision: 'approved',
      grantedMinutes: 30,
      totpCode: generateTotp(adminData.totpSecretBase32),
    },
  });
  assert.equal(approveOk.statusCode, 200);

  // 7. Offline Unlock Code matches device secret
  const offlineRes = await app.inject({
    method: 'GET',
    url: `/devices/${phone.deviceId}/offline-code`,
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(offlineRes.statusCode, 200);
  assert.equal(
    offlineRes.json().offlineUnlockCode,
    generateOfflineUnlockCode(phone.offlineUnlockSecretHex, phone.deviceId),
  );

  // 8. Superdev Hard-Lock blocks Group Admin & records audit logs
  const hardLockRes = await app.inject({
    method: 'POST',
    url: `/superdev/groups/${groupId}/hard-lock`,
    headers: { authorization: `Bearer ${superToken}` },
    payload: { locked: true },
  });
  assert.equal(hardLockRes.statusCode, 200);

  const adminBlocked = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/mode`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { mode: 'bedtime_lockdown' },
  });
  assert.equal(adminBlocked.statusCode, 403);
  assert.equal(adminBlocked.json().error, 'SUPERDEV_HARD_LOCKED');

  // 9. CGNAT IP collision detection across two groups
  const group2Res = await app.inject({
    method: 'POST',
    url: '/groups',
    headers: { authorization: `Bearer ${superToken}` },
    payload: { name: 'Second Family', groupType: 'family' },
  });
  const group2Id = group2Res.json().group.id as string;

  const r1 = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/routers`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { label: 'Home MTN Router', vendorHint: 'MTN' },
  });
  const r2 = await app.inject({
    method: 'POST',
    url: `/groups/${group2Id}/routers`,
    headers: { authorization: `Bearer ${superToken}` },
    payload: { label: 'Second MTN Router', vendorHint: 'MTN' },
  });

  const hb1 = await app.inject({
    method: 'POST',
    url: `/groups/${groupId}/routers/${r1.json().router.id}/heartbeat`,
    headers: { authorization: `Bearer ${adminToken}` },
    payload: { ipv4: '102.89.10.5' },
  });
  assert.equal(hb1.json().cgnatCollisionWarning, false);

  const hb2 = await app.inject({
    method: 'POST',
    url: `/groups/${group2Id}/routers/${r2.json().router.id}/heartbeat`,
    headers: { authorization: `Bearer ${superToken}` },
    payload: { ipv4: '102.89.10.5' },
  });
  assert.equal(hb2.json().cgnatCollisionWarning, true);

  // 10. Apple .mobileconfig DoH profile generation (v1 iOS/macOS DNS-only support)
  const appleProfileRes = await app.inject({
    method: 'GET',
    url: `/groups/${groupId}/apple-dns-profile`,
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(appleProfileRes.statusCode, 200);
  assert.ok(appleProfileRes.body.includes('com.apple.dnsSettings.managed'));
  assert.ok(appleProfileRes.body.includes(groupRes.json().group.dohToken));

  const auditRes = await app.inject({
    method: 'GET',
    url: '/superdev/audit-logs',
    headers: { authorization: `Bearer ${superToken}` },
  });
  assert.equal(auditRes.statusCode, 200);
  assert.ok(auditRes.json().auditLogs.length >= 4);

  await app.close();
});
