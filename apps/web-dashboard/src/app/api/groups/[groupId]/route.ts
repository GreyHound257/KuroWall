import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { getSessionAccount } from '@/lib/auth';
import { generateOfflineUnlockCode, randomToken, sha256Hex } from '@/lib/crypto';
import { getSql } from '@/lib/db';
import { assertGroupAccess, verifyStepUpTotp } from '@/lib/route-helpers';

const MODE_STRICTNESS: Record<string, number> = {
  normal: 0,
  study_work_only: 1,
  bedtime_lockdown: 2,
};

export async function GET(
  _req: Request,
  context: { params: Promise<{ groupId: string }> },
) {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { groupId } = await context.params;
  const access = await assertGroupAccess(account, groupId);
  if ('error' in access) return access.error;

  const sql = getSql();
  const [templates, members, devices, routers, rules, unlockRequests, kuroPacks] =
    await Promise.all([
      sql`SELECT * FROM templates WHERE group_id = ${groupId} ORDER BY created_at ASC`,
      sql`SELECT * FROM members WHERE group_id = ${groupId} ORDER BY created_at ASC`,
      sql`
        SELECT id, group_id, member_id, name, platform, enrollment_tier, bundle_version, telemetry_json, last_seen_at, created_at
        FROM devices WHERE group_id = ${groupId} ORDER BY created_at DESC
      `,
      sql`SELECT * FROM routers WHERE group_id = ${groupId} ORDER BY created_at DESC`,
      sql`SELECT * FROM policy_rules WHERE group_id = ${groupId} ORDER BY created_at DESC`,
      sql`SELECT * FROM unlock_requests WHERE group_id = ${groupId} ORDER BY created_at DESC LIMIT 30`,
      sql`SELECT * FROM service_packs ORDER BY slug ASC`,
    ]);

  const dnsDomain = process.env.DNS_DOMAIN ?? 'dns.kurowall.local';
  const dohToken = String(access.group.doh_token);

  return NextResponse.json({
    group: access.group,
    templates,
    members,
    devices,
    routers,
    rules,
    unlockRequests,
    kuroPacks,
    dnsEndpoints: {
      dohUrl: `https://${dnsDomain}/dns-query/${dohToken}`,
      dotHostname: `${dohToken}.${dnsDomain}`,
    },
  });
}

export async function POST(
  req: Request,
  context: { params: Promise<{ groupId: string }> },
) {
  const account = await getSessionAccount();
  if (!account) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { groupId } = await context.params;
  const access = await assertGroupAccess(account, groupId);
  if ('error' in access) return access.error;
  const group = access.group;

  const body = (await req.json()) as Record<string, unknown>;
  const action = String(body.action ?? '');
  const sql = getSql();

  if (action === 'switch_mode') {
    const nextMode = String(body.mode ?? 'normal');
    if (!(nextMode in MODE_STRICTNESS)) {
      return NextResponse.json({ error: 'Invalid mode' }, { status: 400 });
    }
    if (group.superdev_hard_locked && account.role !== 'superdev') {
      return NextResponse.json(
        { error: 'SUPERDEV_HARD_LOCKED', message: 'Group is hard-locked by Superdev.' },
        { status: 403 },
      );
    }
    const isWeakening = MODE_STRICTNESS[nextMode] < MODE_STRICTNESS[String(group.active_mode)];
    if (isWeakening) {
      const errRes = verifyStepUpTotp(account, body.totpCode as string | undefined);
      if (errRes) return errRes;
    }

    await sql`UPDATE groups SET active_mode = ${nextMode} WHERE id = ${groupId}`;
    await sql`
      INSERT INTO audit_logs (actor_account_id, group_id, action, details_json)
      VALUES (${account.id}, ${groupId}, 'group.mode_changed', ${JSON.stringify({ previousMode: group.active_mode, nextMode })}::jsonb)
    `;
    return NextResponse.json({ activeMode: nextMode });
  }

  if (action === 'create_member') {
    const displayName = String(body.displayName ?? '').trim();
    const sharedQuotas = (body.sharedQuotasMinutes ?? {}) as Record<string, number>;
    if (!displayName) {
      return NextResponse.json({ error: 'Display name required' }, { status: 400 });
    }
    const rows = await sql`
      INSERT INTO members (id, group_id, display_name, shared_quotas_json)
      VALUES (${crypto.randomUUID()}, ${groupId}, ${displayName}, ${JSON.stringify(sharedQuotas)}::jsonb)
      RETURNING *
    `;
    return NextResponse.json({ member: rows[0] }, { status: 201 });
  }

  if (action === 'add_rule') {
    const layer = String(body.layer ?? 'group_baseline');
    const ruleType = String(body.ruleType ?? '');
    const target = String(body.target ?? '').trim();
    if (!ruleType || !target) {
      return NextResponse.json({ error: 'ruleType and target required' }, { status: 400 });
    }
    if (layer === 'superdev_hard_lock' && account.role !== 'superdev') {
      return NextResponse.json({ error: 'Superdev role required for Hard-Lock' }, { status: 403 });
    }
    if (ruleType === 'app_allow' || ruleType === 'domain_allow') {
      const errRes = verifyStepUpTotp(account, body.totpCode as string | undefined);
      if (errRes) return errRes;
    }
    const rows = await sql`
      INSERT INTO policy_rules (id, group_id, member_id, device_id, layer, rule_type, target, payload_json, enabled)
      VALUES (
        ${crypto.randomUUID()},
        ${groupId},
        ${(body.memberId as string | undefined) || null},
        ${(body.deviceId as string | undefined) || null},
        ${layer},
        ${ruleType},
        ${target},
        ${JSON.stringify(body.payload ?? {})}::jsonb,
        TRUE
      )
      RETURNING *
    `;
    return NextResponse.json({ rule: rows[0] }, { status: 201 });
  }

  if (action === 'delete_rule') {
    const ruleId = String(body.ruleId ?? '');
    const ruleRows = await sql`SELECT * FROM policy_rules WHERE id = ${ruleId} AND group_id = ${groupId} LIMIT 1`;
    const rule = ruleRows[0];
    if (!rule) return NextResponse.json({ error: 'Rule not found' }, { status: 404 });
    if (rule.layer === 'superdev_hard_lock' && account.role !== 'superdev') {
      return NextResponse.json({ error: 'Cannot delete Superdev Hard-Lock rule' }, { status: 403 });
    }
    const errRes = verifyStepUpTotp(account, body.totpCode as string | undefined);
    if (errRes) return errRes;

    await sql`DELETE FROM policy_rules WHERE id = ${ruleId}`;
    return NextResponse.json({ deleted: true, ruleId });
  }

  if (action === 'create_invite') {
    const rawToken = randomToken(24);
    const tier = body.enrollmentTier === 'strict_mdm' ? 'strict_mdm' : 'standard';
    const memberId = (body.memberId as string | undefined) || null;
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
    await sql`
      INSERT INTO family_invites (id, group_id, member_id, token_hash, enrollment_tier, expires_at, created_by)
      VALUES (${crypto.randomUUID()}, ${groupId}, ${memberId}, ${sha256Hex(rawToken)}, ${tier}, ${expiresAt}, ${account.id})
    `;
    return NextResponse.json({
      inviteToken: rawToken,
      deepLink: `kurowall://enroll?token=${encodeURIComponent(rawToken)}`,
      expiresAtIso: expiresAt,
    });
  }

  if (action === 'resolve_unlock') {
    const requestId = String(body.requestId ?? '');
    const decision = body.decision === 'approved' ? 'approved' : 'denied';
    const grantedMinutes = Number(body.grantedMinutes ?? 30);

    if (decision === 'approved') {
      const errRes = verifyStepUpTotp(account, body.totpCode as string | undefined);
      if (errRes) return errRes;
    }

    const expiresAt =
      decision === 'approved'
        ? new Date(Date.now() + grantedMinutes * 60 * 1000).toISOString()
        : null;

    await sql`
      UPDATE unlock_requests
      SET status = ${decision},
          granted_minutes = ${decision === 'approved' ? grantedMinutes : null},
          expires_at = ${expiresAt},
          resolved_by = ${account.id},
          resolved_at = NOW()
      WHERE id = ${requestId} AND group_id = ${groupId}
    `;
    return NextResponse.json({ requestId, status: decision });
  }

  if (action === 'offline_code') {
    if (!account.totpVerified) {
      return NextResponse.json(
        { error: 'TOTP_SESSION_REQUIRED', message: 'Sign in with TOTP first.' },
        { status: 403 },
      );
    }
    const deviceId = String(body.deviceId ?? '');
    const devRows = await sql`
      SELECT id, offline_unlock_secret_enc
      FROM devices
      WHERE id = ${deviceId} AND group_id = ${groupId}
      LIMIT 1
    `;
    const dev = devRows[0];
    if (!dev) return NextResponse.json({ error: 'Device not found' }, { status: 404 });

    const code = generateOfflineUnlockCode(String(dev.offline_unlock_secret_enc), String(dev.id));
    await sql`
      INSERT INTO audit_logs (actor_account_id, group_id, action, details_json)
      VALUES (${account.id}, ${groupId}, 'device.offline_code_generated', ${JSON.stringify({ deviceId })}::jsonb)
    `;
    return NextResponse.json({ deviceId, offlineUnlockCode: code, validForSeconds: 300 });
  }

  if (action === 'add_router') {
    const label = String(body.label ?? '').trim();
    const vendorHint = String(body.vendorHint ?? '').trim() || null;
    if (!label) return NextResponse.json({ error: 'Router label required' }, { status: 400 });

    const rows = await sql`
      INSERT INTO routers (id, group_id, label, vendor_hint, cgnat_collision_warning)
      VALUES (${crypto.randomUUID()}, ${groupId}, ${label}, ${vendorHint}, FALSE)
      RETURNING *
    `;
    return NextResponse.json({ router: rows[0] }, { status: 201 });
  }

  if (action === 'router_heartbeat') {
    const routerId = String(body.routerId ?? '');
    const ipv4 = String(body.ipv4 ?? '').trim();
    if (!routerId || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ipv4)) {
      return NextResponse.json({ error: 'Valid routerId and IPv4 required' }, { status: 400 });
    }
    const collisions = await sql`
      UPDATE routers SET cgnat_collision_warning = TRUE
      WHERE group_id <> ${groupId} AND bound_ipv4 = ${ipv4}::inet
      RETURNING id
    `;
    const warn = collisions.length > 0;
    const rows = await sql`
      UPDATE routers
      SET bound_ipv4 = ${ipv4}::inet,
          last_ip_refresh_at = NOW(),
          cgnat_collision_warning = ${warn}
      WHERE id = ${routerId} AND group_id = ${groupId}
      RETURNING *
    `;
    return NextResponse.json({ router: rows[0], cgnatCollisionWarning: warn });
  }

  return NextResponse.json({ error: 'Unsupported action' }, { status: 400 });
}
