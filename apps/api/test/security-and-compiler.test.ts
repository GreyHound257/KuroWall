import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { KuroPackRecord, PolicyRuleRecord } from '@kurowall/shared';
import { compileDevicePolicy } from '../src/policy/compiler.ts';
import {
  generateBase32Secret,
  generateEd25519KeyPair,
  generateOfflineUnlockCode,
  generateTotp,
  verifyOfflineUnlockCode,
  verifyPolicyBundleSignature,
  verifyTotp,
} from '../src/security/crypto.ts';

test('TOTP and Offline Unlock Codes verify valid codes and reject invalid codes', () => {
  const secret = generateBase32Secret();
  const now = 1_760_000_000_000;
  const code = generateTotp(secret, now);
  assert.equal(verifyTotp(secret, code, now), true);
  assert.equal(verifyTotp(secret, '000000', now), false);

  const offlineSecret = crypto.randomBytes(32).toString('hex');
  const deviceId = crypto.randomUUID();
  const offlineCode = generateOfflineUnlockCode(offlineSecret, deviceId, now);
  assert.equal(offlineCode.length, 8);
  assert.equal(verifyOfflineUnlockCode(offlineSecret, deviceId, offlineCode, now), true);
  assert.equal(verifyOfflineUnlockCode(offlineSecret, 'other-device', offlineCode, now), false);
});

test('5-tier policy compiler enforces precedence, KuroPacks, shared quotas, and Ed25519 signatures', () => {
  const { privateKeyPem, publicKeyPem } = generateEd25519KeyPair();
  const groupId = crypto.randomUUID();
  const memberId = crypto.randomUUID();
  const deviceId = crypto.randomUUID();

  const kuroPacksBySlug: Record<string, KuroPackRecord> = {
    'roblox-embedded': {
      id: 'pack-1',
      slug: 'roblox-embedded',
      displayName: 'Roblox',
      domains: ['roblox.com', 'rbxcdn.com'],
      updatedAtIso: new Date().toISOString(),
    },
  };

  const rules: PolicyRuleRecord[] = [
    // Group baseline allows youtube.com
    {
      id: 'r1',
      groupId,
      layer: 'group_baseline',
      ruleType: 'domain_allow',
      target: 'youtube.com',
      payload: {},
      enabled: true,
    },
    // Member template blocks roblox-embedded KuroPack
    {
      id: 'r2',
      groupId,
      memberId,
      layer: 'member_template',
      ruleType: 'service_pack_block',
      target: 'roblox-embedded',
      payload: {},
      enabled: true,
    },
    // Device override allows rbxcdn.com, EXCEPT...
    {
      id: 'r3',
      groupId,
      deviceId,
      layer: 'device_override',
      ruleType: 'domain_allow',
      target: 'rbxcdn.com',
      payload: {},
      enabled: true,
    },
    // Superdev Hard-Lock blocks youtube.com AND com.superdev.locked
    {
      id: 'r4',
      groupId,
      layer: 'superdev_hard_lock',
      ruleType: 'domain_block',
      target: 'youtube.com',
      payload: {},
      enabled: true,
    },
    {
      id: 'r5',
      groupId,
      layer: 'superdev_hard_lock',
      ruleType: 'app_block',
      target: 'com.superdev.locked',
      payload: {},
      enabled: true,
    },
  ];

  const bundle = compileDevicePolicy({
    bundleVersion: 1,
    groupId,
    memberId,
    deviceId,
    activeMode: 'study_work_only',
    superdevHardLocked: true,
    rules,
    kuroPacksBySlug,
    memberSharedQuotasMinutes: { 'com.tiktok.app': 30 },
    memberUsedMinutesToday: { 'com.tiktok.app': 30 }, // Quota reached across member's devices!
    activeUnlockGrants: [
      // Even a timed unlock grant cannot override Superdev Hard-Lock
      { target: 'youtube.com', expiresAtIso: new Date(Date.now() + 60_000).toISOString() },
    ],
    privateKeyPem,
  });

  assert.equal(bundle.zeroTrustAllowlistOnly, true);
  assert.equal(bundle.superdevHardLocked, true);
  assert.ok(bundle.blockedDomains.includes('youtube.com'));
  assert.ok(bundle.blockedDomains.includes('roblox.com'));
  assert.ok(bundle.allowedDomains.includes('rbxcdn.com'));
  assert.ok(bundle.blockedAppIds.includes('com.superdev.locked'));
  assert.ok(bundle.blockedAppIds.includes('com.tiktok.app'));
  assert.equal(verifyPolicyBundleSignature(bundle, publicKeyPem), true);

  // Tampering with bundle breaks signature verification
  const tampered = { ...bundle, blockedAppIds: [] };
  assert.equal(verifyPolicyBundleSignature(tampered, publicKeyPem), false);
});
