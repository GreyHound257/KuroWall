import { Pool, type QueryResultRow } from 'pg';
import type {
  DeviceTelemetryPayload,
  KuroPackRecord,
  OperationalMode,
  PolicyRuleRecord,
} from '@kurowall/shared';
import type { ActiveUnlockGrant } from '../policy/compiler.ts';
import type {
  AccountRecord,
  AuditLogRecord,
  DeviceRecord,
  FamilyInviteRecord,
  GroupRecord,
  GroupSummaryRecord,
  KuroWallStore,
  MemberRecord,
  RouterRecord,
  TemplateRecord,
  UnlockRequestRecord,
} from './store.ts';

function toIso(value: Date | string | null | undefined): string | undefined {
  if (!value) return undefined;
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function mapAccount(row: QueryResultRow): AccountRecord {
  return {
    id: row.id,
    email: row.email,
    passwordHash: row.password_hash,
    role: row.role,
    totpSecretBase32: row.totp_secret_enc,
    totpEnabled: Boolean(row.totp_enabled),
    createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
  };
}

function mapGroup(row: QueryResultRow, adminAccountIds: string[]): GroupRecord {
  return {
    id: row.id,
    name: row.name,
    groupType: row.group_type,
    activeMode: row.active_mode,
    superdevHardLocked: Boolean(row.superdev_hard_locked),
    dohToken: row.doh_token,
    adminAccountIds,
    createdBy: row.created_by,
    createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
  };
}

function mapDevice(row: QueryResultRow): DeviceRecord {
  const telemetry =
    row.telemetry_json && Object.keys(row.telemetry_json).length > 0
      ? (row.telemetry_json as DeviceTelemetryPayload)
      : undefined;
  return {
    id: row.id,
    groupId: row.group_id,
    memberId: row.member_id ?? null,
    name: row.name,
    platform: row.platform,
    enrollmentTier: row.enrollment_tier,
    offlineUnlockSecretHex: row.offline_unlock_secret_enc,
    deviceTokenHash: row.device_token_hash,
    bundleVersion: Number(row.bundle_version ?? 0),
    telemetry,
    lastSeenAtIso: toIso(row.last_seen_at),
    createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
  };
}

function mapRouter(row: QueryResultRow): RouterRecord {
  return {
    id: row.id,
    groupId: row.group_id,
    label: row.label,
    vendorHint: row.vendor_hint ?? undefined,
    boundIpv4: row.bound_ipv4 ? String(row.bound_ipv4).replace(/\/32$/, '') : undefined,
    ddnsHostname: row.ddns_hostname ?? undefined,
    cgnatCollisionWarning: Boolean(row.cgnat_collision_warning),
    lastIpRefreshAtIso: toIso(row.last_ip_refresh_at),
    createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
  };
}

function mapPolicyRule(row: QueryResultRow): PolicyRuleRecord {
  return {
    id: row.id,
    groupId: row.group_id,
    memberId: row.member_id ?? null,
    deviceId: row.device_id ?? null,
    layer: row.layer,
    ruleType: row.rule_type,
    target: row.target,
    payload: (row.payload_json ?? {}) as Record<string, unknown>,
    enabled: Boolean(row.enabled),
  };
}

function mapUnlockRequest(row: QueryResultRow): UnlockRequestRecord {
  return {
    id: row.id,
    groupId: row.group_id,
    deviceId: row.device_id,
    target: row.target,
    reason: row.reason ?? undefined,
    status: row.status,
    grantedMinutes: row.granted_minutes ?? undefined,
    expiresAtIso: toIso(row.expires_at),
    resolvedBy: row.resolved_by ?? undefined,
    createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    resolvedAtIso: toIso(row.resolved_at),
  };
}

export class PostgresStore implements KuroWallStore {
  readonly pool: Pool;

  constructor(databaseUrl: string) {
    this.pool = new Pool({
      connectionString: databaseUrl,
      ssl:
        databaseUrl.includes('sslmode=require') || databaseUrl.includes('neon.tech')
          ? { rejectUnauthorized: false }
          : undefined,
    });
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  async hasAnySuperdev(): Promise<boolean> {
    const res = await this.pool.query(
      `SELECT 1 FROM accounts WHERE role = 'superdev' LIMIT 1`,
    );
    return res.rowCount !== null && res.rowCount > 0;
  }

  async createAccount(account: AccountRecord): Promise<AccountRecord> {
    const res = await this.pool.query(
      `INSERT INTO accounts (id, email, password_hash, role, totp_secret_enc, totp_enabled, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [
        account.id,
        account.email,
        account.passwordHash,
        account.role,
        account.totpSecretBase32,
        account.totpEnabled,
        account.createdAtIso,
      ],
    );
    return mapAccount(res.rows[0]);
  }

  async getAccountById(id: string): Promise<AccountRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM accounts WHERE id = $1`, [id]);
    return res.rows[0] ? mapAccount(res.rows[0]) : undefined;
  }

  async getAccountByEmail(email: string): Promise<AccountRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM accounts WHERE email = $1`, [
      email.toLowerCase(),
    ]);
    return res.rows[0] ? mapAccount(res.rows[0]) : undefined;
  }

  async enableAccountTotp(id: string): Promise<void> {
    await this.pool.query(`UPDATE accounts SET totp_enabled = TRUE WHERE id = $1`, [id]);
  }

  private async getGroupAdmins(groupId: string): Promise<string[]> {
    const res = await this.pool.query(
      `SELECT account_id FROM group_admins WHERE group_id = $1`,
      [groupId],
    );
    return res.rows.map((r) => r.account_id);
  }

  async createGroup(group: GroupRecord): Promise<GroupRecord> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const res = await client.query(
        `INSERT INTO groups (id, name, group_type, active_mode, superdev_hard_locked, doh_token, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING *`,
        [
          group.id,
          group.name,
          group.groupType,
          group.activeMode,
          group.superdevHardLocked,
          group.dohToken,
          group.createdBy,
          group.createdAtIso,
        ],
      );
      for (const adminId of group.adminAccountIds) {
        await client.query(
          `INSERT INTO group_admins (group_id, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
          [group.id, adminId],
        );
      }
      await client.query('COMMIT');
      return mapGroup(res.rows[0], group.adminAccountIds);
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async getGroup(id: string): Promise<GroupRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM groups WHERE id = $1`, [id]);
    if (!res.rows[0]) return undefined;
    const admins = await this.getGroupAdmins(id);
    return mapGroup(res.rows[0], admins);
  }

  async listAllGroups(): Promise<GroupRecord[]> {
    const res = await this.pool.query(`SELECT * FROM groups ORDER BY created_at ASC`);
    return Promise.all(
      res.rows.map(async (row) => mapGroup(row, await this.getGroupAdmins(row.id))),
    );
  }

  async listGroupsWithCounts(): Promise<GroupSummaryRecord[]> {
    const res = await this.pool.query(`
      SELECT g.*,
        (SELECT COUNT(*)::int FROM members m WHERE m.group_id = g.id) AS member_count,
        (SELECT COUNT(*)::int FROM devices d WHERE d.group_id = g.id) AS device_count,
        (SELECT COUNT(*)::int FROM routers r WHERE r.group_id = g.id) AS router_count
      FROM groups g
      ORDER BY g.created_at ASC
    `);
    return Promise.all(
      res.rows.map(async (row) => ({
        ...mapGroup(row, await this.getGroupAdmins(row.id)),
        memberCount: Number(row.member_count ?? 0),
        deviceCount: Number(row.device_count ?? 0),
        routerCount: Number(row.router_count ?? 0),
      })),
    );
  }

  async listGroupsForAccount(
    accountId: string,
    role: 'superdev' | 'group_admin',
  ): Promise<GroupRecord[]> {
    if (role === 'superdev') return this.listAllGroups();
    const res = await this.pool.query(
      `SELECT g.* FROM groups g
       JOIN group_admins ga ON ga.group_id = g.id
       WHERE ga.account_id = $1`,
      [accountId],
    );
    return Promise.all(
      res.rows.map(async (row) => mapGroup(row, await this.getGroupAdmins(row.id))),
    );
  }

  async setGroupHardLocked(groupId: string, locked: boolean): Promise<void> {
    await this.pool.query(`UPDATE groups SET superdev_hard_locked = $2 WHERE id = $1`, [
      groupId,
      locked,
    ]);
  }

  async setGroupMode(groupId: string, mode: OperationalMode): Promise<void> {
    await this.pool.query(`UPDATE groups SET active_mode = $2 WHERE id = $1`, [groupId, mode]);
  }

  async createTemplate(template: TemplateRecord): Promise<TemplateRecord> {
    const res = await this.pool.query(
      `INSERT INTO templates (id, group_id, name, rules_json, created_at)
       VALUES ($1, $2, $3, $4::jsonb, $5)
       RETURNING *`,
      [
        template.id,
        template.groupId,
        template.name,
        JSON.stringify(template.rules),
        template.createdAtIso,
      ],
    );
    const row = res.rows[0];
    return {
      id: row.id,
      groupId: row.group_id,
      name: row.name,
      rules: row.rules_json,
      createdAtIso: toIso(row.created_at) ?? template.createdAtIso,
    };
  }

  async getTemplate(id: string): Promise<TemplateRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM templates WHERE id = $1`, [id]);
    const row = res.rows[0];
    if (!row) return undefined;
    return {
      id: row.id,
      groupId: row.group_id,
      name: row.name,
      rules: Array.isArray(row.rules_json) ? row.rules_json : [],
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    };
  }

  async listTemplatesByGroup(groupId: string): Promise<TemplateRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM templates WHERE group_id = $1 ORDER BY created_at ASC`,
      [groupId],
    );
    return res.rows.map((row) => ({
      id: row.id,
      groupId: row.group_id,
      name: row.name,
      rules: Array.isArray(row.rules_json) ? row.rules_json : [],
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    }));
  }

  async createMember(member: MemberRecord): Promise<MemberRecord> {
    const res = await this.pool.query(
      `INSERT INTO members (id, group_id, display_name, template_id, shared_quotas_json, created_at)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6)
       RETURNING *`,
      [
        member.id,
        member.groupId,
        member.displayName,
        member.templateId ?? null,
        JSON.stringify(member.sharedQuotasMinutes),
        member.createdAtIso,
      ],
    );
    const row = res.rows[0];
    return {
      id: row.id,
      groupId: row.group_id,
      displayName: row.display_name,
      templateId: row.template_id ?? null,
      sharedQuotasMinutes: row.shared_quotas_json ?? {},
      createdAtIso: toIso(row.created_at) ?? member.createdAtIso,
    };
  }

  async getMember(id: string): Promise<MemberRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM members WHERE id = $1`, [id]);
    const row = res.rows[0];
    if (!row) return undefined;
    return {
      id: row.id,
      groupId: row.group_id,
      displayName: row.display_name,
      templateId: row.template_id ?? null,
      sharedQuotasMinutes: row.shared_quotas_json ?? {},
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    };
  }

  async listMembersByGroup(groupId: string): Promise<MemberRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM members WHERE group_id = $1 ORDER BY created_at ASC`,
      [groupId],
    );
    return res.rows.map((row) => ({
      id: row.id,
      groupId: row.group_id,
      displayName: row.display_name,
      templateId: row.template_id ?? null,
      sharedQuotasMinutes: row.shared_quotas_json ?? {},
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    }));
  }

  async listKuroPacks(): Promise<KuroPackRecord[]> {
    const res = await this.pool.query(`SELECT * FROM service_packs ORDER BY slug ASC`);
    return res.rows.map((row) => ({
      id: row.id,
      slug: row.slug,
      displayName: row.display_name,
      domains: row.domains ?? [],
      updatedBy: row.updated_by ?? null,
      updatedAtIso: toIso(row.updated_at) ?? new Date().toISOString(),
    }));
  }

  async getKuroPacksMap(): Promise<Record<string, KuroPackRecord>> {
    const packs = await this.listKuroPacks();
    return Object.fromEntries(packs.map((p) => [p.slug, p]));
  }

  async upsertKuroPack(pack: KuroPackRecord): Promise<KuroPackRecord> {
    const res = await this.pool.query(
      `INSERT INTO service_packs (id, slug, display_name, domains, updated_by, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (slug) DO UPDATE SET
         display_name = EXCLUDED.display_name,
         domains = EXCLUDED.domains,
         updated_by = EXCLUDED.updated_by,
         updated_at = EXCLUDED.updated_at
       RETURNING *`,
      [pack.id, pack.slug, pack.displayName, pack.domains, pack.updatedBy ?? null, pack.updatedAtIso],
    );
    const row = res.rows[0];
    return {
      id: row.id,
      slug: row.slug,
      displayName: row.display_name,
      domains: row.domains ?? [],
      updatedBy: row.updated_by ?? null,
      updatedAtIso: toIso(row.updated_at) ?? pack.updatedAtIso,
    };
  }

  async createPolicyRule(rule: PolicyRuleRecord): Promise<PolicyRuleRecord> {
    const res = await this.pool.query(
      `INSERT INTO policy_rules (id, group_id, member_id, device_id, layer, rule_type, target, payload_json, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
       RETURNING *`,
      [
        rule.id,
        rule.groupId,
        rule.memberId ?? null,
        rule.deviceId ?? null,
        rule.layer,
        rule.ruleType,
        rule.target,
        JSON.stringify(rule.payload),
        rule.enabled,
      ],
    );
    return mapPolicyRule(res.rows[0]);
  }

  async getPolicyRule(id: string): Promise<PolicyRuleRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM policy_rules WHERE id = $1`, [id]);
    return res.rows[0] ? mapPolicyRule(res.rows[0]) : undefined;
  }

  async deletePolicyRule(id: string): Promise<void> {
    await this.pool.query(`DELETE FROM policy_rules WHERE id = $1`, [id]);
  }

  async listPolicyRulesByGroup(groupId: string): Promise<PolicyRuleRecord[]> {
    const res = await this.pool.query(`SELECT * FROM policy_rules WHERE group_id = $1`, [groupId]);
    return res.rows.map(mapPolicyRule);
  }

  async createInvite(invite: FamilyInviteRecord): Promise<FamilyInviteRecord> {
    await this.pool.query(
      `INSERT INTO family_invites (id, group_id, member_id, token_hash, enrollment_tier, expires_at, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        invite.id,
        invite.groupId,
        invite.memberId ?? null,
        invite.tokenHash,
        invite.enrollmentTier,
        invite.expiresAtIso,
        invite.createdBy,
        invite.createdAtIso,
      ],
    );
    return invite;
  }

  async getInviteByTokenHash(tokenHash: string): Promise<FamilyInviteRecord | undefined> {
    const res = await this.pool.query(
      `SELECT * FROM family_invites WHERE token_hash = $1`,
      [tokenHash],
    );
    const row = res.rows[0];
    if (!row) return undefined;
    return {
      id: row.id,
      groupId: row.group_id,
      memberId: row.member_id ?? null,
      tokenHash: row.token_hash,
      enrollmentTier: row.enrollment_tier,
      expiresAtIso: toIso(row.expires_at) ?? new Date().toISOString(),
      redeemedAtIso: toIso(row.redeemed_at),
      createdBy: row.created_by,
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    };
  }

  async markInviteRedeemed(inviteId: string, redeemedAtIso: string): Promise<void> {
    await this.pool.query(`UPDATE family_invites SET redeemed_at = $2 WHERE id = $1`, [
      inviteId,
      redeemedAtIso,
    ]);
  }

  async createDevice(device: DeviceRecord): Promise<DeviceRecord> {
    const res = await this.pool.query(
      `INSERT INTO devices (
         id, group_id, member_id, name, platform, enrollment_tier,
         offline_unlock_secret_enc, device_token_hash, bundle_version, last_seen_at, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
       RETURNING *`,
      [
        device.id,
        device.groupId,
        device.memberId ?? null,
        device.name,
        device.platform,
        device.enrollmentTier,
        device.offlineUnlockSecretHex,
        device.deviceTokenHash,
        device.bundleVersion,
        device.lastSeenAtIso ?? null,
        device.createdAtIso,
      ],
    );
    return mapDevice(res.rows[0]);
  }

  async getDevice(id: string): Promise<DeviceRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM devices WHERE id = $1`, [id]);
    return res.rows[0] ? mapDevice(res.rows[0]) : undefined;
  }

  async getDeviceByTokenHash(tokenHash: string): Promise<DeviceRecord | undefined> {
    const res = await this.pool.query(
      `SELECT * FROM devices WHERE device_token_hash = $1`,
      [tokenHash],
    );
    return res.rows[0] ? mapDevice(res.rows[0]) : undefined;
  }

  async listDevicesByGroup(groupId: string): Promise<DeviceRecord[]> {
    const res = await this.pool.query(`SELECT * FROM devices WHERE group_id = $1`, [groupId]);
    return res.rows.map(mapDevice);
  }

  async listDevicesByMember(memberId: string): Promise<DeviceRecord[]> {
    const res = await this.pool.query(`SELECT * FROM devices WHERE member_id = $1`, [memberId]);
    return res.rows.map(mapDevice);
  }

  async incrementDeviceBundleVersion(deviceId: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE devices SET bundle_version = bundle_version + 1 WHERE id = $1 RETURNING bundle_version`,
      [deviceId],
    );
    return Number(res.rows[0]?.bundle_version ?? 1);
  }

  async updateDeviceTelemetry(
    deviceId: string,
    telemetry: DeviceTelemetryPayload,
    seenAtIso: string,
  ): Promise<void> {
    await this.pool.query(
      `UPDATE devices SET telemetry_json = $2::jsonb, last_seen_at = $3 WHERE id = $1`,
      [deviceId, JSON.stringify(telemetry), seenAtIso],
    );
  }

  async getMemberQuotaUsageToday(memberId: string, date = new Date()): Promise<Record<string, number>> {
    const day = date.toISOString().slice(0, 10);
    const res = await this.pool.query(
      `SELECT target, used_minutes FROM quota_usage_daily WHERE member_id = $1 AND usage_date = $2`,
      [memberId, day],
    );
    const out: Record<string, number> = {};
    for (const row of res.rows) {
      out[row.target] = Number(row.used_minutes);
    }
    return out;
  }

  async addMemberQuotaUsage(
    memberId: string,
    target: string,
    addMinutes: number,
    date = new Date(),
  ): Promise<number> {
    const day = date.toISOString().slice(0, 10);
    const res = await this.pool.query(
      `INSERT INTO quota_usage_daily (member_id, usage_date, target, used_minutes, updated_at)
       VALUES ($1, $2, $3, $4, NOW())
       ON CONFLICT (member_id, usage_date, target) DO UPDATE SET
         used_minutes = quota_usage_daily.used_minutes + EXCLUDED.used_minutes,
         updated_at = NOW()
       RETURNING used_minutes`,
      [memberId, day, target, addMinutes],
    );
    return Number(res.rows[0].used_minutes);
  }

  async createUnlockRequest(req: UnlockRequestRecord): Promise<UnlockRequestRecord> {
    const res = await this.pool.query(
      `INSERT INTO unlock_requests (id, group_id, device_id, target, reason, status, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [req.id, req.groupId, req.deviceId, req.target, req.reason ?? null, req.status, req.createdAtIso],
    );
    return mapUnlockRequest(res.rows[0]);
  }

  async getUnlockRequest(id: string): Promise<UnlockRequestRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM unlock_requests WHERE id = $1`, [id]);
    return res.rows[0] ? mapUnlockRequest(res.rows[0]) : undefined;
  }

  async listUnlockRequestsByGroup(groupId: string): Promise<UnlockRequestRecord[]> {
    const res = await this.pool.query(
      `SELECT * FROM unlock_requests WHERE group_id = $1 ORDER BY created_at DESC`,
      [groupId],
    );
    return res.rows.map(mapUnlockRequest);
  }

  async listActiveUnlockGrantsForDevice(
    deviceId: string,
    now = new Date(),
  ): Promise<ActiveUnlockGrant[]> {
    const res = await this.pool.query(
      `SELECT target, expires_at FROM unlock_requests
       WHERE device_id = $1 AND status = 'approved' AND expires_at > $2`,
      [deviceId, now.toISOString()],
    );
    return res.rows.map((r) => ({
      target: r.target,
      expiresAtIso: toIso(r.expires_at) ?? now.toISOString(),
    }));
  }

  async resolveUnlockRequest(req: UnlockRequestRecord): Promise<void> {
    await this.pool.query(
      `UPDATE unlock_requests
       SET status = $2, granted_minutes = $3, expires_at = $4, resolved_by = $5, resolved_at = $6
       WHERE id = $1`,
      [
        req.id,
        req.status,
        req.grantedMinutes ?? null,
        req.expiresAtIso ?? null,
        req.resolvedBy ?? null,
        req.resolvedAtIso ?? null,
      ],
    );
  }

  async createRouter(router: RouterRecord): Promise<RouterRecord> {
    const res = await this.pool.query(
      `INSERT INTO routers (id, group_id, label, vendor_hint, ddns_hostname, cgnat_collision_warning, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [
        router.id,
        router.groupId,
        router.label,
        router.vendorHint ?? null,
        router.ddnsHostname ?? null,
        router.cgnatCollisionWarning,
        router.createdAtIso,
      ],
    );
    return mapRouter(res.rows[0]);
  }

  async getRouter(id: string): Promise<RouterRecord | undefined> {
    const res = await this.pool.query(`SELECT * FROM routers WHERE id = $1`, [id]);
    return res.rows[0] ? mapRouter(res.rows[0]) : undefined;
  }

  async listRoutersByGroup(groupId: string): Promise<RouterRecord[]> {
    const res = await this.pool.query(`SELECT * FROM routers WHERE group_id = $1`, [groupId]);
    return res.rows.map(mapRouter);
  }

  async updateRouterHeartbeatAndDetectCollisions(
    groupId: string,
    routerId: string,
    ipv4: string,
    seenAtIso: string,
  ): Promise<{ router: RouterRecord; collidingGroupIds: string[]; collidingRouterIds: string[] }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const collisions = await client.query(
        `UPDATE routers
         SET cgnat_collision_warning = TRUE
         WHERE group_id <> $1 AND bound_ipv4 = $2::inet
         RETURNING id, group_id`,
        [groupId, ipv4],
      );

      const hasCollision = collisions.rows.length > 0;
      const updated = await client.query(
        `UPDATE routers
         SET bound_ipv4 = $2::inet,
             last_ip_refresh_at = $3,
             cgnat_collision_warning = $4
         WHERE id = $1
         RETURNING *`,
        [routerId, ipv4, seenAtIso, hasCollision],
      );
      await client.query('COMMIT');

      const collidingGroupIds = [...new Set(collisions.rows.map((r) => String(r.group_id)))];
      const collidingRouterIds = collisions.rows.map((r) => String(r.id));
      return {
        router: mapRouter(updated.rows[0]),
        collidingGroupIds,
        collidingRouterIds,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async appendAudit(entry: Omit<AuditLogRecord, 'id' | 'createdAtIso'>): Promise<AuditLogRecord> {
    const res = await this.pool.query(
      `INSERT INTO audit_logs (actor_account_id, group_id, action, details_json)
       VALUES ($1, $2, $3, $4::jsonb)
       RETURNING *`,
      [
        entry.actorAccountId ?? null,
        entry.groupId ?? null,
        entry.action,
        JSON.stringify(entry.details),
      ],
    );
    const row = res.rows[0];
    return {
      id: Number(row.id),
      actorAccountId: row.actor_account_id ?? null,
      groupId: row.group_id ?? null,
      action: row.action,
      details: row.details_json ?? {},
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    };
  }

  async listAuditLogs(): Promise<AuditLogRecord[]> {
    const res = await this.pool.query(`SELECT * FROM audit_logs ORDER BY id ASC`);
    return res.rows.map((row) => ({
      id: Number(row.id),
      actorAccountId: row.actor_account_id ?? null,
      groupId: row.group_id ?? null,
      action: row.action,
      details: row.details_json ?? {},
      createdAtIso: toIso(row.created_at) ?? new Date().toISOString(),
    }));
  }
}
