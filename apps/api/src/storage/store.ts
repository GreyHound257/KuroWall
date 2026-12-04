import type {
  CompiledGroupDnsRules,
  DeviceTelemetryPayload,
  EnrollmentTier,
  GroupType,
  KuroPackRecord,
  OperationalMode,
  Platform,
  PolicyRuleRecord,
  RuleType,
} from '@kurowall/shared';
import type { ActiveUnlockGrant } from '../policy/compiler.ts';

export interface AccountRecord {
  id: string;
  email: string;
  passwordHash: string;
  role: 'superdev' | 'group_admin';
  totpSecretBase32: string;
  totpEnabled: boolean;
  createdAtIso: string;
}

export interface GroupRecord {
  id: string;
  name: string;
  groupType: GroupType;
  activeMode: OperationalMode;
  superdevHardLocked: boolean;
  dohToken: string;
  adminAccountIds: string[];
  createdBy: string;
  createdAtIso: string;
}

export interface GroupSummaryRecord extends GroupRecord {
  memberCount: number;
  deviceCount: number;
  routerCount: number;
}

export interface TemplateRuleSpec {
  ruleType: RuleType;
  target: string;
  payload: Record<string, unknown>;
}

export interface TemplateRecord {
  id: string;
  groupId: string;
  name: string;
  rules: TemplateRuleSpec[];
  createdAtIso: string;
}

export interface MemberRecord {
  id: string;
  groupId: string;
  displayName: string;
  templateId?: string | null;
  sharedQuotasMinutes: Record<string, number>;
  createdAtIso: string;
}

export interface DeviceRecord {
  id: string;
  groupId: string;
  memberId?: string | null;
  name: string;
  platform: Platform;
  enrollmentTier: EnrollmentTier;
  offlineUnlockSecretHex: string;
  deviceTokenHash: string;
  bundleVersion: number;
  telemetry?: DeviceTelemetryPayload;
  lastSeenAtIso?: string;
  createdAtIso: string;
}

export interface RouterRecord {
  id: string;
  groupId: string;
  label: string;
  vendorHint?: string;
  boundIpv4?: string;
  ddnsHostname?: string;
  cgnatCollisionWarning: boolean;
  lastIpRefreshAtIso?: string;
  createdAtIso: string;
}

export interface FamilyInviteRecord {
  id: string;
  groupId: string;
  memberId?: string | null;
  tokenHash: string;
  enrollmentTier: 'standard' | 'strict_mdm';
  expiresAtIso: string;
  redeemedAtIso?: string;
  createdBy: string;
  createdAtIso: string;
}

export interface UnlockRequestRecord {
  id: string;
  groupId: string;
  deviceId: string;
  target: string;
  reason?: string;
  status: 'pending' | 'approved' | 'denied' | 'expired';
  grantedMinutes?: number;
  expiresAtIso?: string;
  resolvedBy?: string;
  createdAtIso: string;
  resolvedAtIso?: string;
}

export interface AuditLogRecord {
  id: number;
  actorAccountId?: string | null;
  groupId?: string | null;
  action: string;
  details: Record<string, unknown>;
  createdAtIso: string;
}

export interface DnsCachePublisher {
  publishGroupRules(rules: CompiledGroupDnsRules, boundIpv4s: string[]): Promise<void>;
}

export class NoopDnsCachePublisher implements DnsCachePublisher {
  async publishGroupRules(): Promise<void> {}
}

export interface KuroWallStore {
  hasAnySuperdev(): Promise<boolean>;
  createAccount(account: AccountRecord): Promise<AccountRecord>;
  getAccountById(id: string): Promise<AccountRecord | undefined>;
  getAccountByEmail(email: string): Promise<AccountRecord | undefined>;
  enableAccountTotp(id: string): Promise<void>;

  createGroup(group: GroupRecord): Promise<GroupRecord>;
  getGroup(id: string): Promise<GroupRecord | undefined>;
  listAllGroups(): Promise<GroupRecord[]>;
  listGroupsWithCounts(): Promise<GroupSummaryRecord[]>;
  listGroupsForAccount(accountId: string, role: 'superdev' | 'group_admin'): Promise<GroupRecord[]>;
  setGroupHardLocked(groupId: string, locked: boolean): Promise<void>;
  setGroupMode(groupId: string, mode: OperationalMode): Promise<void>;

  createTemplate(template: TemplateRecord): Promise<TemplateRecord>;
  getTemplate(id: string): Promise<TemplateRecord | undefined>;
  listTemplatesByGroup(groupId: string): Promise<TemplateRecord[]>;

  createMember(member: MemberRecord): Promise<MemberRecord>;
  getMember(id: string): Promise<MemberRecord | undefined>;
  listMembersByGroup(groupId: string): Promise<MemberRecord[]>;

  listKuroPacks(): Promise<KuroPackRecord[]>;
  getKuroPacksMap(): Promise<Record<string, KuroPackRecord>>;
  upsertKuroPack(pack: KuroPackRecord): Promise<KuroPackRecord>;

  createPolicyRule(rule: PolicyRuleRecord): Promise<PolicyRuleRecord>;
  getPolicyRule(id: string): Promise<PolicyRuleRecord | undefined>;
  deletePolicyRule(id: string): Promise<void>;
  listPolicyRulesByGroup(groupId: string): Promise<PolicyRuleRecord[]>;

  createInvite(invite: FamilyInviteRecord): Promise<FamilyInviteRecord>;
  getInviteByTokenHash(tokenHash: string): Promise<FamilyInviteRecord | undefined>;
  markInviteRedeemed(inviteId: string, redeemedAtIso: string): Promise<void>;

  createDevice(device: DeviceRecord): Promise<DeviceRecord>;
  getDevice(id: string): Promise<DeviceRecord | undefined>;
  getDeviceByTokenHash(tokenHash: string): Promise<DeviceRecord | undefined>;
  listDevicesByGroup(groupId: string): Promise<DeviceRecord[]>;
  listDevicesByMember(memberId: string): Promise<DeviceRecord[]>;
  incrementDeviceBundleVersion(deviceId: string): Promise<number>;
  updateDeviceTelemetry(deviceId: string, telemetry: DeviceTelemetryPayload, seenAtIso: string): Promise<void>;

  getMemberQuotaUsageToday(memberId: string, date?: Date): Promise<Record<string, number>>;
  addMemberQuotaUsage(memberId: string, target: string, addMinutes: number, date?: Date): Promise<number>;

  createUnlockRequest(req: UnlockRequestRecord): Promise<UnlockRequestRecord>;
  getUnlockRequest(id: string): Promise<UnlockRequestRecord | undefined>;
  listUnlockRequestsByGroup(groupId: string): Promise<UnlockRequestRecord[]>;
  listActiveUnlockGrantsForDevice(deviceId: string, now?: Date): Promise<ActiveUnlockGrant[]>;
  resolveUnlockRequest(req: UnlockRequestRecord): Promise<void>;

  createRouter(router: RouterRecord): Promise<RouterRecord>;
  getRouter(id: string): Promise<RouterRecord | undefined>;
  listRoutersByGroup(groupId: string): Promise<RouterRecord[]>;
  updateRouterHeartbeatAndDetectCollisions(
    groupId: string,
    routerId: string,
    ipv4: string,
    seenAtIso: string,
  ): Promise<{ router: RouterRecord; collidingGroupIds: string[]; collidingRouterIds: string[] }>;

  appendAudit(entry: Omit<AuditLogRecord, 'id' | 'createdAtIso'>): Promise<AuditLogRecord>;
  listAuditLogs(): Promise<AuditLogRecord[]>;
}

export class InMemoryStore implements KuroWallStore {
  accounts = new Map<string, AccountRecord>();
  accountsByEmail = new Map<string, string>();
  groups = new Map<string, GroupRecord>();
  templates = new Map<string, TemplateRecord>();
  members = new Map<string, MemberRecord>();
  devices = new Map<string, DeviceRecord>();
  deviceIdByTokenHash = new Map<string, string>();
  routers = new Map<string, RouterRecord>();
  kuroPacksBySlug = new Map<string, KuroPackRecord>();
  policyRules = new Map<string, PolicyRuleRecord>();
  invitesByTokenHash = new Map<string, FamilyInviteRecord>();
  unlockRequests = new Map<string, UnlockRequestRecord>();
  quotaUsageDaily = new Map<string, number>();
  auditLogs: AuditLogRecord[] = [];
  private auditSeq = 1;

  constructor() {
    this.seedDefaultKuroPacks();
  }

  private seedDefaultKuroPacks(): void {
    const now = new Date().toISOString();
    const defaults: KuroPackRecord[] = [
      {
        id: 'pack-roblox-embedded',
        slug: 'roblox-embedded',
        displayName: 'Roblox In-Game & Asset Endpoints',
        domains: ['roblox.com', 'rbxcdn.com', 'apis.roblox.com', 'gamejoin.roblox.com'],
        updatedBy: null,
        updatedAtIso: now,
      },
      {
        id: 'pack-youtube-embeds',
        slug: 'youtube-embeds',
        displayName: 'YouTube Video & Shorts Streaming Endpoints',
        domains: ['youtube.com', 'googlevideo.com', 'ytimg.com', 'youtu.be'],
        updatedBy: null,
        updatedAtIso: now,
      },
      {
        id: 'pack-tiktok-feeds',
        slug: 'tiktok-feeds',
        displayName: 'TikTok Feed & CDN Endpoints',
        domains: ['tiktok.com', 'tiktokcdn.com', 'tiktokv.com', 'musical.ly'],
        updatedBy: null,
        updatedAtIso: now,
      },
    ];
    for (const pack of defaults) {
      this.kuroPacksBySlug.set(pack.slug, pack);
    }
  }

  async hasAnySuperdev(): Promise<boolean> {
    return [...this.accounts.values()].some((a) => a.role === 'superdev');
  }

  async createAccount(account: AccountRecord): Promise<AccountRecord> {
    this.accounts.set(account.id, account);
    this.accountsByEmail.set(account.email, account.id);
    return account;
  }

  async getAccountById(id: string): Promise<AccountRecord | undefined> {
    return this.accounts.get(id);
  }

  async getAccountByEmail(email: string): Promise<AccountRecord | undefined> {
    const id = this.accountsByEmail.get(email.toLowerCase());
    return id ? this.accounts.get(id) : undefined;
  }

  async enableAccountTotp(id: string): Promise<void> {
    const acc = this.accounts.get(id);
    if (acc) acc.totpEnabled = true;
  }

  async createGroup(group: GroupRecord): Promise<GroupRecord> {
    this.groups.set(group.id, group);
    return group;
  }

  async getGroup(id: string): Promise<GroupRecord | undefined> {
    return this.groups.get(id);
  }

  async listAllGroups(): Promise<GroupRecord[]> {
    return [...this.groups.values()];
  }

  async listGroupsWithCounts(): Promise<GroupSummaryRecord[]> {
    return [...this.groups.values()].map((g) => ({
      ...g,
      memberCount: [...this.members.values()].filter((m) => m.groupId === g.id).length,
      deviceCount: [...this.devices.values()].filter((d) => d.groupId === g.id).length,
      routerCount: [...this.routers.values()].filter((r) => r.groupId === g.id).length,
    }));
  }

  async listGroupsForAccount(
    accountId: string,
    role: 'superdev' | 'group_admin',
  ): Promise<GroupRecord[]> {
    return [...this.groups.values()].filter(
      (g) => role === 'superdev' || g.adminAccountIds.includes(accountId),
    );
  }

  async setGroupHardLocked(groupId: string, locked: boolean): Promise<void> {
    const g = this.groups.get(groupId);
    if (g) g.superdevHardLocked = locked;
  }

  async setGroupMode(groupId: string, mode: OperationalMode): Promise<void> {
    const g = this.groups.get(groupId);
    if (g) g.activeMode = mode;
  }

  async createTemplate(template: TemplateRecord): Promise<TemplateRecord> {
    this.templates.set(template.id, template);
    return template;
  }

  async getTemplate(id: string): Promise<TemplateRecord | undefined> {
    return this.templates.get(id);
  }

  async listTemplatesByGroup(groupId: string): Promise<TemplateRecord[]> {
    return [...this.templates.values()].filter((t) => t.groupId === groupId);
  }

  async createMember(member: MemberRecord): Promise<MemberRecord> {
    this.members.set(member.id, member);
    return member;
  }

  async getMember(id: string): Promise<MemberRecord | undefined> {
    return this.members.get(id);
  }

  async listMembersByGroup(groupId: string): Promise<MemberRecord[]> {
    return [...this.members.values()].filter((m) => m.groupId === groupId);
  }

  async listKuroPacks(): Promise<KuroPackRecord[]> {
    return [...this.kuroPacksBySlug.values()];
  }

  async getKuroPacksMap(): Promise<Record<string, KuroPackRecord>> {
    return Object.fromEntries(this.kuroPacksBySlug.entries());
  }

  async upsertKuroPack(pack: KuroPackRecord): Promise<KuroPackRecord> {
    const existing = this.kuroPacksBySlug.get(pack.slug);
    const saved = { ...pack, id: existing?.id ?? pack.id };
    this.kuroPacksBySlug.set(pack.slug, saved);
    return saved;
  }

  async createPolicyRule(rule: PolicyRuleRecord): Promise<PolicyRuleRecord> {
    this.policyRules.set(rule.id, rule);
    return rule;
  }

  async getPolicyRule(id: string): Promise<PolicyRuleRecord | undefined> {
    return this.policyRules.get(id);
  }

  async deletePolicyRule(id: string): Promise<void> {
    this.policyRules.delete(id);
  }

  async listPolicyRulesByGroup(groupId: string): Promise<PolicyRuleRecord[]> {
    return [...this.policyRules.values()].filter((r) => r.groupId === groupId);
  }

  async createInvite(invite: FamilyInviteRecord): Promise<FamilyInviteRecord> {
    this.invitesByTokenHash.set(invite.tokenHash, invite);
    return invite;
  }

  async getInviteByTokenHash(tokenHash: string): Promise<FamilyInviteRecord | undefined> {
    return this.invitesByTokenHash.get(tokenHash);
  }

  async markInviteRedeemed(inviteId: string, redeemedAtIso: string): Promise<void> {
    for (const inv of this.invitesByTokenHash.values()) {
      if (inv.id === inviteId) {
        inv.redeemedAtIso = redeemedAtIso;
      }
    }
  }

  async createDevice(device: DeviceRecord): Promise<DeviceRecord> {
    this.devices.set(device.id, device);
    this.deviceIdByTokenHash.set(device.deviceTokenHash, device.id);
    return device;
  }

  async getDevice(id: string): Promise<DeviceRecord | undefined> {
    return this.devices.get(id);
  }

  async getDeviceByTokenHash(tokenHash: string): Promise<DeviceRecord | undefined> {
    const id = this.deviceIdByTokenHash.get(tokenHash);
    return id ? this.devices.get(id) : undefined;
  }

  async listDevicesByGroup(groupId: string): Promise<DeviceRecord[]> {
    return [...this.devices.values()].filter((d) => d.groupId === groupId);
  }

  async listDevicesByMember(memberId: string): Promise<DeviceRecord[]> {
    return [...this.devices.values()].filter((d) => d.memberId === memberId);
  }

  async incrementDeviceBundleVersion(deviceId: string): Promise<number> {
    const d = this.devices.get(deviceId);
    if (!d) return 1;
    d.bundleVersion += 1;
    return d.bundleVersion;
  }

  async updateDeviceTelemetry(
    deviceId: string,
    telemetry: DeviceTelemetryPayload,
    seenAtIso: string,
  ): Promise<void> {
    const d = this.devices.get(deviceId);
    if (d) {
      d.telemetry = telemetry;
      d.lastSeenAtIso = seenAtIso;
    }
  }

  async getMemberQuotaUsageToday(memberId: string, date = new Date()): Promise<Record<string, number>> {
    const day = date.toISOString().slice(0, 10);
    const prefix = `${memberId}:${day}:`;
    const usage: Record<string, number> = {};
    for (const [k, minutes] of this.quotaUsageDaily.entries()) {
      if (k.startsWith(prefix)) {
        usage[k.slice(prefix.length)] = minutes;
      }
    }
    return usage;
  }

  async addMemberQuotaUsage(
    memberId: string,
    target: string,
    addMinutes: number,
    date = new Date(),
  ): Promise<number> {
    const day = date.toISOString().slice(0, 10);
    const key = `${memberId}:${day}:${target}`;
    const next = (this.quotaUsageDaily.get(key) ?? 0) + addMinutes;
    this.quotaUsageDaily.set(key, next);
    return next;
  }

  async createUnlockRequest(req: UnlockRequestRecord): Promise<UnlockRequestRecord> {
    this.unlockRequests.set(req.id, req);
    return req;
  }

  async getUnlockRequest(id: string): Promise<UnlockRequestRecord | undefined> {
    return this.unlockRequests.get(id);
  }

  async listUnlockRequestsByGroup(groupId: string): Promise<UnlockRequestRecord[]> {
    return [...this.unlockRequests.values()].filter((u) => u.groupId === groupId);
  }

  async listActiveUnlockGrantsForDevice(
    deviceId: string,
    now = new Date(),
  ): Promise<ActiveUnlockGrant[]> {
    const grants: ActiveUnlockGrant[] = [];
    for (const req of this.unlockRequests.values()) {
      if (
        req.deviceId === deviceId &&
        req.status === 'approved' &&
        req.expiresAtIso &&
        Date.parse(req.expiresAtIso) > now.getTime()
      ) {
        grants.push({ target: req.target, expiresAtIso: req.expiresAtIso });
      }
    }
    return grants;
  }

  async resolveUnlockRequest(req: UnlockRequestRecord): Promise<void> {
    this.unlockRequests.set(req.id, req);
  }

  async createRouter(router: RouterRecord): Promise<RouterRecord> {
    this.routers.set(router.id, router);
    return router;
  }

  async getRouter(id: string): Promise<RouterRecord | undefined> {
    return this.routers.get(id);
  }

  async listRoutersByGroup(groupId: string): Promise<RouterRecord[]> {
    return [...this.routers.values()].filter((r) => r.groupId === groupId);
  }

  async updateRouterHeartbeatAndDetectCollisions(
    groupId: string,
    routerId: string,
    ipv4: string,
    seenAtIso: string,
  ): Promise<{ router: RouterRecord; collidingGroupIds: string[]; collidingRouterIds: string[] }> {
    const router = this.routers.get(routerId);
    if (!router) throw new Error('Router not found');

    router.boundIpv4 = ipv4;
    router.lastIpRefreshAtIso = seenAtIso;

    const collidingRouters = [...this.routers.values()].filter(
      (r) => r.groupId !== groupId && r.boundIpv4 === ipv4,
    );
    router.cgnatCollisionWarning = collidingRouters.length > 0;
    const collidingGroupIds = new Set<string>();
    const collidingRouterIds: string[] = [];
    for (const other of collidingRouters) {
      other.cgnatCollisionWarning = true;
      collidingGroupIds.add(other.groupId);
      collidingRouterIds.push(other.id);
    }

    return { router, collidingGroupIds: [...collidingGroupIds], collidingRouterIds };
  }

  async appendAudit(entry: Omit<AuditLogRecord, 'id' | 'createdAtIso'>): Promise<AuditLogRecord> {
    const record: AuditLogRecord = {
      id: this.auditSeq++,
      ...entry,
      createdAtIso: new Date().toISOString(),
    };
    this.auditLogs.push(record);
    return record;
  }

  async listAuditLogs(): Promise<AuditLogRecord[]> {
    return this.auditLogs;
  }
}
