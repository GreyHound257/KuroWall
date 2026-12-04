import crypto from 'node:crypto';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import websocket from '@fastify/websocket';
import { z } from 'zod';
import {
  DeviceTelemetryPayloadSchema,
  GroupTypeSchema,
  OperationalModeSchema,
  PlatformSchema,
  PolicyLayerSchema,
  RuleTypeSchema,
  type OperationalMode,
  type PolicyRuleRecord,
  type SignedPolicyBundle,
} from '@kurowall/shared';
import { compileDevicePolicy, compileGroupDnsRules } from './policy/compiler.ts';
import {
  buildOtpAuthUri,
  generateBase32Secret,
  generateEd25519KeyPair,
  generateOfflineUnlockCode,
  hashPassword,
  randomToken,
  sha256Hex,
  signJwt,
  verifyJwt,
  verifyPassword,
  verifyTotp,
  type AuthTokenClaims,
} from './security/crypto.ts';
import {
  InMemoryStore,
  NoopDnsCachePublisher,
  type AccountRecord,
  type DeviceRecord,
  type DnsCachePublisher,
  type GroupRecord,
  type KuroWallStore,
} from './storage/store.ts';

export interface KuroWallCoreOptions {
  jwtSecret?: string;
  signingPrivateKeyPem?: string;
  signingPublicKeyPem?: string;
  store?: KuroWallStore;
  dnsPublisher?: DnsCachePublisher;
}

const MODE_STRICTNESS: Record<OperationalMode, number> = {
  normal: 0,
  study_work_only: 1,
  bedtime_lockdown: 2,
};

export function buildKuroWallServer(options: KuroWallCoreOptions = {}): {
  app: FastifyInstance;
  store: KuroWallStore;
  publicKeyPem: string;
} {
  const app = Fastify({ logger: false });
  const store: KuroWallStore = options.store ?? new InMemoryStore();
  const dnsPublisher = options.dnsPublisher ?? new NoopDnsCachePublisher();
  const jwtSecret = options.jwtSecret ?? process.env.JWT_SECRET ?? 'dev-jwt-secret-change-me';

  const keyPair =
    options.signingPrivateKeyPem && options.signingPublicKeyPem
      ? {
          privateKeyPem: options.signingPrivateKeyPem,
          publicKeyPem: options.signingPublicKeyPem,
        }
      : generateEd25519KeyPair();

  app.register(websocket);

  const deviceSockets = new Map<string, Set<{ send: (data: string) => void }>>();
  const groupAdminSockets = new Map<string, Set<{ send: (data: string) => void }>>();

  function broadcastToDevice(deviceId: string, event: string, payload: unknown): void {
    const sockets = deviceSockets.get(deviceId);
    if (!sockets) return;
    const msg = JSON.stringify({ event, payload, sentAtIso: new Date().toISOString() });
    for (const sock of sockets) {
      try {
        sock.send(msg);
      } catch {
        // Ignore broken socket writes
      }
    }
  }

  function broadcastToGroupAdmins(groupId: string, event: string, payload: unknown): void {
    const sockets = groupAdminSockets.get(groupId);
    if (!sockets) return;
    const msg = JSON.stringify({ event, payload, sentAtIso: new Date().toISOString() });
    for (const sock of sockets) {
      try {
        sock.send(msg);
      } catch {
        // Ignore broken socket writes
      }
    }
  }

  async function compileBundleForDevice(
    device: DeviceRecord,
    group: GroupRecord,
  ): Promise<SignedPolicyBundle> {
    const member = device.memberId ? await store.getMember(device.memberId) : undefined;
    const templateRules: PolicyRuleRecord[] = [];
    if (member?.templateId) {
      const tpl = await store.getTemplate(member.templateId);
      if (tpl) {
        tpl.rules.forEach((r, idx) => {
          templateRules.push({
            id: `tpl-${tpl.id}-${idx}`,
            groupId: group.id,
            memberId: member.id,
            layer: 'member_template',
            ruleType: r.ruleType,
            target: r.target,
            payload: r.payload,
            enabled: true,
          });
        });
      }
    }

    const groupRules = await store.listPolicyRulesByGroup(group.id);
    const kuroPacksBySlug = await store.getKuroPacksMap();
    const memberUsedMinutesToday = member
      ? await store.getMemberQuotaUsageToday(member.id)
      : undefined;
    const activeUnlockGrants = await store.listActiveUnlockGrantsForDevice(device.id);
    const bundleVersion = await store.incrementDeviceBundleVersion(device.id);

    return compileDevicePolicy({
      bundleVersion,
      groupId: group.id,
      memberId: device.memberId,
      deviceId: device.id,
      activeMode: group.activeMode,
      superdevHardLocked: group.superdevHardLocked,
      rules: [...groupRules, ...templateRules],
      kuroPacksBySlug,
      memberSharedQuotasMinutes: member?.sharedQuotasMinutes,
      memberUsedMinutesToday,
      activeUnlockGrants,
      privateKeyPem: keyPair.privateKeyPem,
    });
  }

  async function syncGroupPolicyToEdge(group: GroupRecord): Promise<void> {
    const [groupRules, kuroPacksBySlug, routers, devices] = await Promise.all([
      store.listPolicyRulesByGroup(group.id),
      store.getKuroPacksMap(),
      store.listRoutersByGroup(group.id),
      store.listDevicesByGroup(group.id),
    ]);

    const compiledDns = compileGroupDnsRules({
      groupId: group.id,
      dohToken: group.dohToken,
      activeMode: group.activeMode,
      superdevHardLocked: group.superdevHardLocked,
      rules: groupRules,
      kuroPacksBySlug,
    });
    const boundIpv4s = routers.filter((r) => r.boundIpv4).map((r) => r.boundIpv4 as string);

    await dnsPublisher.publishGroupRules(compiledDns, boundIpv4s);

    for (const device of devices) {
      const bundle = await compileBundleForDevice(device, group);
      broadcastToDevice(device.id, 'policy.updated', bundle);
    }
  }

  async function requireAccountAuth(
    req: FastifyRequest,
    reply: FastifyReply,
  ): Promise<{ claims: AuthTokenClaims; account: AccountRecord } | null> {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) {
      reply.code(401).send({ error: 'Missing Bearer token' });
      return null;
    }
    const claims = verifyJwt(header.slice(7), jwtSecret);
    if (!claims) {
      reply.code(401).send({ error: 'Invalid or expired token' });
      return null;
    }
    const account = await store.getAccountById(claims.sub);
    if (!account) {
      reply.code(401).send({ error: 'Account not found' });
      return null;
    }
    return { claims, account };
  }

  async function requireGroupAccess(
    account: AccountRecord,
    groupId: string,
    reply: FastifyReply,
  ): Promise<GroupRecord | null> {
    const group = await store.getGroup(groupId);
    if (!group) {
      reply.code(404).send({ error: 'Group not found' });
      return null;
    }
    if (account.role !== 'superdev' && !group.adminAccountIds.includes(account.id)) {
      reply.code(403).send({ error: 'Forbidden for this group' });
      return null;
    }
    return group;
  }

  function requireStepUpTotp(
    account: AccountRecord,
    req: FastifyRequest,
    bodyTotpCode: string | undefined,
    reply: FastifyReply,
  ): boolean {
    const headerCode =
      typeof req.headers['x-step-up-totp'] === 'string'
        ? req.headers['x-step-up-totp']
        : undefined;
    const code = bodyTotpCode ?? headerCode;
    if (!account.totpEnabled) {
      reply.code(403).send({
        error: '2FA_SETUP_REQUIRED',
        message: 'TOTP Authenticator must be enabled before performing unlock/weaken actions.',
      });
      return false;
    }
    if (!code || !verifyTotp(account.totpSecretBase32, code)) {
      reply.code(403).send({
        error: 'STEP_UP_TOTP_REQUIRED',
        message: 'Valid 6-digit TOTP Authenticator code required (biometrics alone cannot unlock).',
      });
      return false;
    }
    return true;
  }

  async function requireDeviceAuth(
    req: FastifyRequest,
    deviceId: string,
    reply: FastifyReply,
  ): Promise<{ device: DeviceRecord; group: GroupRecord } | null> {
    const token =
      typeof req.headers['x-device-token'] === 'string'
        ? req.headers['x-device-token']
        : undefined;
    if (!token) {
      reply.code(401).send({ error: 'Missing X-Device-Token' });
      return null;
    }
    const device = await store.getDeviceByTokenHash(sha256Hex(token));
    if (!device || device.id !== deviceId) {
      reply.code(401).send({ error: 'Invalid device token' });
      return null;
    }
    const group = await store.getGroup(device.groupId);
    if (!group) {
      reply.code(404).send({ error: 'Group not found' });
      return null;
    }
    return { device, group };
  }

  // --- Health ---
  app.get('/health', async () => ({ status: 'ok', service: 'kurowall-core' }));

  // --- WebSocket Gateway ---
  app.get('/ws', { websocket: true }, async (socket, req) => {
    const url = new URL(req.url, 'http://localhost');
    const deviceToken = url.searchParams.get('deviceToken');
    const bearer = url.searchParams.get('token');

    if (deviceToken) {
      const device = await store.getDeviceByTokenHash(sha256Hex(deviceToken));
      if (!device) {
        socket.close(1008, 'Invalid device token');
        return;
      }
      let set = deviceSockets.get(device.id);
      if (!set) {
        set = new Set();
        deviceSockets.set(device.id, set);
      }
      set.add(socket);
      socket.on('close', () => set?.delete(socket));
      return;
    }

    if (bearer) {
      const claims = verifyJwt(bearer, jwtSecret);
      if (!claims) {
        socket.close(1008, 'Invalid auth token');
        return;
      }
      const groups = await store.listGroupsForAccount(claims.sub, claims.role);
      const subscribedGroups: string[] = [];
      for (const group of groups) {
        let set = groupAdminSockets.get(group.id);
        if (!set) {
          set = new Set();
          groupAdminSockets.set(group.id, set);
        }
        set.add(socket);
        subscribedGroups.push(group.id);
      }
      socket.on('close', () => {
        for (const gid of subscribedGroups) {
          groupAdminSockets.get(gid)?.delete(socket);
        }
      });
      return;
    }

    socket.close(1008, 'Authentication required');
  });

  // --- Auth & TOTP ---
  const RegisterSchema = z.object({
    email: z.string().email(),
    password: z.string().min(8),
  });

  app.post('/auth/bootstrap-superdev', async (req, reply) => {
    if (await store.hasAnySuperdev()) {
      return reply.code(409).send({ error: 'Superdev already bootstrapped' });
    }
    const parsed = RegisterSchema.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: parsed.error.flatten() });

    const email = parsed.data.email.toLowerCase();
    const secret = generateBase32Secret();
    const account = await store.createAccount({
      id: crypto.randomUUID(),
      email,
      passwordHash: hashPassword(parsed.data.password),
      role: 'superdev',
      totpSecretBase32: secret,
      totpEnabled: false,
      createdAtIso: new Date().toISOString(),
    });
    await store.appendAudit({
      actorAccountId: account.id,
      action: 'superdev.bootstrapped',
      details: { email },
    });

    return reply.code(201).send({
      accountId: account.id,
      role: account.role,
      totpSecretBase32: secret,
      otpAuthUri: buildOtpAuthUri(email, secret),
    });
  });

  app.post('/auth/register-admin', async (req, reply) => {
    const parsed = RegisterSchema.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: parsed.error.flatten() });

    const email = parsed.data.email.toLowerCase();
    if (await store.getAccountByEmail(email)) {
      return reply.code(409).send({ error: 'Email already registered' });
    }
    const secret = generateBase32Secret();
    const account = await store.createAccount({
      id: crypto.randomUUID(),
      email,
      passwordHash: hashPassword(parsed.data.password),
      role: 'group_admin',
      totpSecretBase32: secret,
      totpEnabled: false,
      createdAtIso: new Date().toISOString(),
    });

    return reply.code(201).send({
      accountId: account.id,
      role: account.role,
      totpSecretBase32: secret,
      otpAuthUri: buildOtpAuthUri(email, secret),
    });
  });

  const LoginSchema = z.object({
    email: z.string().email(),
    password: z.string().min(1),
    totpCode: z.string().optional(),
  });

  app.post('/auth/login', async (req, reply) => {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) return reply.code(400).send({ error: parsed.error.flatten() });

    const account = await store.getAccountByEmail(parsed.data.email.toLowerCase());
    if (!account || !verifyPassword(parsed.data.password, account.passwordHash)) {
      return reply.code(401).send({ error: 'Invalid credentials' });
    }

    let totpVerified = false;
    if (parsed.data.totpCode) {
      if (!verifyTotp(account.totpSecretBase32, parsed.data.totpCode)) {
        return reply.code(401).send({ error: 'Invalid TOTP code' });
      }
      await store.enableAccountTotp(account.id);
      account.totpEnabled = true;
      totpVerified = true;
    } else if (account.totpEnabled) {
      return reply.code(401).send({
        error: 'TOTP_REQUIRED',
        message: 'Provide your 6-digit TOTP Authenticator code to sign in.',
      });
    }

    const token = signJwt(
      { sub: account.id, role: account.role, email: account.email, totpVerified },
      jwtSecret,
    );
    return { token, role: account.role, totpEnabled: account.totpEnabled, totpVerified };
  });

  app.post('/auth/totp/verify', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const body = z.object({ totpCode: z.string().length(6) }).safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (!verifyTotp(auth.account.totpSecretBase32, body.data.totpCode)) {
      return reply.code(401).send({ error: 'Invalid TOTP code' });
    }
    await store.enableAccountTotp(auth.account.id);
    const token = signJwt(
      {
        sub: auth.account.id,
        role: auth.account.role,
        email: auth.account.email,
        totpVerified: true,
      },
      jwtSecret,
    );
    return { token, totpEnabled: true, totpVerified: true };
  });

  // --- Superdev Console ---
  app.get('/superdev/groups', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    if (auth.account.role !== 'superdev') {
      return reply.code(403).send({ error: 'Superdev role required' });
    }
    const groups = await store.listGroupsWithCounts();
    return { groups };
  });

  app.post('/superdev/groups/:groupId/hard-lock', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    if (auth.account.role !== 'superdev') {
      return reply.code(403).send({ error: 'Superdev role required' });
    }
    const { groupId } = req.params as { groupId: string };
    const group = await store.getGroup(groupId);
    if (!group) return reply.code(404).send({ error: 'Group not found' });

    const body = z
      .object({ locked: z.boolean(), totpCode: z.string().optional() })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (!body.data.locked && !requireStepUpTotp(auth.account, req, body.data.totpCode, reply)) {
      return;
    }

    await store.setGroupHardLocked(group.id, body.data.locked);
    group.superdevHardLocked = body.data.locked;

    await store.appendAudit({
      actorAccountId: auth.account.id,
      groupId: group.id,
      action: body.data.locked ? 'superdev.hard_lock_enabled' : 'superdev.hard_lock_disabled',
      details: {},
    });
    await syncGroupPolicyToEdge(group);
    return { groupId: group.id, superdevHardLocked: group.superdevHardLocked };
  });

  app.get('/superdev/kuropacks', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    return { kuroPacks: await store.listKuroPacks() };
  });

  app.put('/superdev/kuropacks/:slug', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    if (auth.account.role !== 'superdev') {
      return reply.code(403).send({ error: 'Superdev role required' });
    }
    const { slug } = req.params as { slug: string };
    const body = z
      .object({
        displayName: z.string().min(1),
        domains: z.array(z.string().min(1)),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const updated = await store.upsertKuroPack({
      id: crypto.randomUUID(),
      slug,
      displayName: body.data.displayName,
      domains: body.data.domains.map((d) => d.toLowerCase()),
      updatedBy: auth.account.id,
      updatedAtIso: new Date().toISOString(),
    });
    await store.appendAudit({
      actorAccountId: auth.account.id,
      action: 'superdev.kuropack_upserted',
      details: { slug, domainCount: updated.domains.length },
    });

    const groups = await store.listAllGroups();
    for (const group of groups) {
      await syncGroupPolicyToEdge(group);
    }
    return { kuroPack: updated };
  });

  app.get('/superdev/audit-logs', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    if (auth.account.role !== 'superdev') {
      return reply.code(403).send({ error: 'Superdev role required' });
    }
    return { auditLogs: await store.listAuditLogs() };
  });

  // --- Groups, Modes, Templates, Members, Rules, Invites ---
  app.get('/groups', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const groups = await store.listGroupsForAccount(auth.account.id, auth.account.role);
    return { groups };
  });

  app.get('/groups/:groupId', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const [templates, members, devices, routers, rules, unlockRequests] = await Promise.all([
      store.listTemplatesByGroup(group.id),
      store.listMembersByGroup(group.id),
      store.listDevicesByGroup(group.id),
      store.listRoutersByGroup(group.id),
      store.listPolicyRulesByGroup(group.id),
      store.listUnlockRequestsByGroup(group.id),
    ]);

    return {
      group,
      templates,
      members,
      devices: devices.map(({ deviceTokenHash: _t, offlineUnlockSecretHex: _s, ...safe }) => safe),
      routers,
      rules,
      unlockRequests,
    };
  });

  app.post('/groups', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const body = z
      .object({ name: z.string().min(1), groupType: GroupTypeSchema })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const group = await store.createGroup({
      id: crypto.randomUUID(),
      name: body.data.name,
      groupType: body.data.groupType,
      activeMode: 'normal',
      superdevHardLocked: false,
      dohToken: randomToken(16),
      adminAccountIds: [auth.account.id],
      createdBy: auth.account.id,
      createdAtIso: new Date().toISOString(),
    });
    await syncGroupPolicyToEdge(group);
    return reply.code(201).send({ group });
  });

  app.post('/groups/:groupId/mode', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const body = z
      .object({ mode: OperationalModeSchema, totpCode: z.string().optional() })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (group.superdevHardLocked && auth.account.role !== 'superdev') {
      return reply.code(403).send({
        error: 'SUPERDEV_HARD_LOCKED',
        message: 'This group is hard-locked by a Superdev.',
      });
    }

    const isWeakening = MODE_STRICTNESS[body.data.mode] < MODE_STRICTNESS[group.activeMode];
    if (isWeakening && !requireStepUpTotp(auth.account, req, body.data.totpCode, reply)) {
      return;
    }

    const previousMode = group.activeMode;
    await store.setGroupMode(group.id, body.data.mode);
    group.activeMode = body.data.mode;

    await store.appendAudit({
      actorAccountId: auth.account.id,
      groupId: group.id,
      action: 'group.mode_changed',
      details: { previousMode, nextMode: group.activeMode },
    });

    await syncGroupPolicyToEdge(group);
    return { groupId: group.id, activeMode: group.activeMode };
  });

  app.post('/groups/:groupId/templates', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const body = z
      .object({
        name: z.string().min(1),
        rules: z
          .array(
            z.object({
              ruleType: RuleTypeSchema,
              target: z.string().min(1),
              payload: z.record(z.unknown()).default({}),
            }),
          )
          .default([]),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const template = await store.createTemplate({
      id: crypto.randomUUID(),
      groupId: group.id,
      name: body.data.name,
      rules: body.data.rules,
      createdAtIso: new Date().toISOString(),
    });
    return reply.code(201).send({ template });
  });

  app.post('/groups/:groupId/members', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const body = z
      .object({
        displayName: z.string().min(1),
        templateId: z.string().uuid().optional(),
        sharedQuotasMinutes: z.record(z.number().int().min(0)).default({}),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (body.data.templateId) {
      const tpl = await store.getTemplate(body.data.templateId);
      if (!tpl || tpl.groupId !== group.id) {
        return reply.code(404).send({ error: 'Template not found in group' });
      }
    }

    const member = await store.createMember({
      id: crypto.randomUUID(),
      groupId: group.id,
      displayName: body.data.displayName,
      templateId: body.data.templateId ?? null,
      sharedQuotasMinutes: body.data.sharedQuotasMinutes,
      createdAtIso: new Date().toISOString(),
    });
    return reply.code(201).send({ member });
  });

  app.post('/groups/:groupId/rules', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const body = z
      .object({
        memberId: z.string().uuid().optional(),
        deviceId: z.string().uuid().optional(),
        layer: PolicyLayerSchema.default('group_baseline'),
        ruleType: RuleTypeSchema,
        target: z.string().min(1),
        payload: z.record(z.unknown()).default({}),
        totpCode: z.string().optional(),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (body.data.layer === 'superdev_hard_lock' && auth.account.role !== 'superdev') {
      return reply.code(403).send({ error: 'Only Superdev may create superdev_hard_lock rules' });
    }

    const isAllowRule =
      body.data.ruleType === 'app_allow' || body.data.ruleType === 'domain_allow';
    if (isAllowRule && !requireStepUpTotp(auth.account, req, body.data.totpCode, reply)) {
      return;
    }

    const rule = await store.createPolicyRule({
      id: crypto.randomUUID(),
      groupId: group.id,
      memberId: body.data.memberId ?? null,
      deviceId: body.data.deviceId ?? null,
      layer: body.data.layer,
      ruleType: body.data.ruleType,
      target: body.data.target,
      payload: body.data.payload,
      enabled: true,
    });
    await store.appendAudit({
      actorAccountId: auth.account.id,
      groupId: group.id,
      action: 'policy_rule.created',
      details: { ruleId: rule.id, layer: rule.layer, ruleType: rule.ruleType, target: rule.target },
    });

    await syncGroupPolicyToEdge(group);
    return reply.code(201).send({ rule });
  });

  app.delete('/groups/:groupId/rules/:ruleId', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId, ruleId } = req.params as { groupId: string; ruleId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const rule = await store.getPolicyRule(ruleId);
    if (!rule || rule.groupId !== group.id) {
      return reply.code(404).send({ error: 'Rule not found' });
    }
    if (rule.layer === 'superdev_hard_lock' && auth.account.role !== 'superdev') {
      return reply.code(403).send({ error: 'Cannot delete Superdev Hard-Lock rule' });
    }

    const bodyTotp =
      typeof (req.body as { totpCode?: string } | undefined)?.totpCode === 'string'
        ? (req.body as { totpCode?: string }).totpCode
        : undefined;
    if (!requireStepUpTotp(auth.account, req, bodyTotp, reply)) return;

    await store.deletePolicyRule(ruleId);
    await store.appendAudit({
      actorAccountId: auth.account.id,
      groupId: group.id,
      action: 'policy_rule.deleted',
      details: { ruleId, ruleType: rule.ruleType, target: rule.target },
    });

    await syncGroupPolicyToEdge(group);
    return { deleted: true, ruleId };
  });

  // --- "Add to family" Invites & Device Enrollment ---
  app.post('/groups/:groupId/invites', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const body = z
      .object({
        memberId: z.string().uuid().optional(),
        enrollmentTier: z.enum(['standard', 'strict_mdm']).default('standard'),
        ttlMinutes: z.number().int().min(5).max(1440).default(60),
      })
      .safeParse(req.body ?? {});
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const rawToken = randomToken(24);
    const invite = await store.createInvite({
      id: crypto.randomUUID(),
      groupId: group.id,
      memberId: body.data.memberId ?? null,
      tokenHash: sha256Hex(rawToken),
      enrollmentTier: body.data.enrollmentTier,
      expiresAtIso: new Date(Date.now() + body.data.ttlMinutes * 60 * 1000).toISOString(),
      createdBy: auth.account.id,
      createdAtIso: new Date().toISOString(),
    });

    return reply.code(201).send({
      inviteId: invite.id,
      inviteToken: rawToken,
      deepLink: `kurowall://enroll?token=${encodeURIComponent(rawToken)}`,
      expiresAtIso: invite.expiresAtIso,
    });
  });

  app.post('/enroll', async (req, reply) => {
    const body = z
      .object({
        inviteToken: z.string().min(1),
        deviceName: z.string().min(1),
        platform: PlatformSchema,
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const invite = await store.getInviteByTokenHash(sha256Hex(body.data.inviteToken));
    if (!invite) return reply.code(404).send({ error: 'Invalid invite token' });
    if (invite.redeemedAtIso) return reply.code(409).send({ error: 'Invite already redeemed' });
    if (Date.parse(invite.expiresAtIso) <= Date.now()) {
      return reply.code(410).send({ error: 'Invite expired' });
    }

    const group = await store.getGroup(invite.groupId);
    if (!group) return reply.code(404).send({ error: 'Group not found' });

    const rawDeviceToken = randomToken(32);
    const offlineUnlockSecretHex = crypto.randomBytes(32).toString('hex');
    const nowIso = new Date().toISOString();
    const device = await store.createDevice({
      id: crypto.randomUUID(),
      groupId: group.id,
      memberId: invite.memberId ?? null,
      name: body.data.deviceName,
      platform: body.data.platform,
      enrollmentTier: invite.enrollmentTier,
      offlineUnlockSecretHex,
      deviceTokenHash: sha256Hex(rawDeviceToken),
      bundleVersion: 0,
      lastSeenAtIso: nowIso,
      createdAtIso: nowIso,
    });

    await store.markInviteRedeemed(invite.id, nowIso);
    const initialBundle = await compileBundleForDevice(device, group);
    await store.appendAudit({
      groupId: group.id,
      action: 'device.enrolled',
      details: { deviceId: device.id, platform: device.platform, tier: device.enrollmentTier },
    });

    return reply.code(201).send({
      deviceId: device.id,
      groupId: group.id,
      memberId: device.memberId,
      deviceToken: rawDeviceToken,
      offlineUnlockSecretHex,
      bundleSigningPublicKeyPem: keyPair.publicKeyPem,
      initialPolicyBundle: initialBundle,
    });
  });

  // --- Device Telemetry, Policy Fetch, Shared Quotas, Offline Code & "Ask for Access" ---
  app.post('/devices/:deviceId/telemetry', async (req, reply) => {
    const { deviceId } = req.params as { deviceId: string };
    const devAuth = await requireDeviceAuth(req, deviceId, reply);
    if (!devAuth) return;

    const parsed = DeviceTelemetryPayloadSchema.safeParse({
      ...(req.body as Record<string, unknown>),
      deviceId,
    });
    if (!parsed.success) return reply.code(400).send({ error: parsed.error.flatten() });

    await store.updateDeviceTelemetry(deviceId, parsed.data, new Date().toISOString());
    return { accepted: true, deviceId };
  });

  app.get('/devices/:deviceId/policy', async (req, reply) => {
    const { deviceId } = req.params as { deviceId: string };
    const devAuth = await requireDeviceAuth(req, deviceId, reply);
    if (!devAuth) return;

    const bundle = await compileBundleForDevice(devAuth.device, devAuth.group);
    return { policyBundle: bundle };
  });

  app.post('/devices/:deviceId/quota-usage', async (req, reply) => {
    const { deviceId } = req.params as { deviceId: string };
    const devAuth = await requireDeviceAuth(req, deviceId, reply);
    if (!devAuth) return;

    const body = z
      .object({
        target: z.string().min(1),
        usedMinutesDelta: z.number().int().min(1).max(240),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (!devAuth.device.memberId) {
      return { totalUsedMinutesToday: 0, memberScoped: false };
    }

    const totalUsed = await store.addMemberQuotaUsage(
      devAuth.device.memberId,
      body.data.target,
      body.data.usedMinutesDelta,
    );

    const siblings = await store.listDevicesByMember(devAuth.device.memberId);
    for (const sibling of siblings) {
      const bundle = await compileBundleForDevice(sibling, devAuth.group);
      broadcastToDevice(sibling.id, 'policy.updated', bundle);
    }

    return {
      memberId: devAuth.device.memberId,
      target: body.data.target,
      totalUsedMinutesToday: totalUsed,
    };
  });

  app.post('/devices/:deviceId/unlock-requests', async (req, reply) => {
    const { deviceId } = req.params as { deviceId: string };
    const devAuth = await requireDeviceAuth(req, deviceId, reply);
    if (!devAuth) return;

    const body = z
      .object({
        target: z.string().min(1),
        reason: z.string().max(280).optional(),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const unlockRequest = await store.createUnlockRequest({
      id: crypto.randomUUID(),
      groupId: devAuth.group.id,
      deviceId: devAuth.device.id,
      target: body.data.target,
      reason: body.data.reason,
      status: 'pending',
      createdAtIso: new Date().toISOString(),
    });
    broadcastToGroupAdmins(devAuth.group.id, 'unlock_request.created', unlockRequest);

    return reply.code(201).send({ unlockRequest });
  });

  app.post('/unlock-requests/:requestId/resolve', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { requestId } = req.params as { requestId: string };
    const unlockReq = await store.getUnlockRequest(requestId);
    if (!unlockReq) return reply.code(404).send({ error: 'Unlock request not found' });

    const group = await requireGroupAccess(auth.account, unlockReq.groupId, reply);
    if (!group) return;

    const body = z
      .object({
        decision: z.enum(['approved', 'denied']),
        grantedMinutes: z.number().int().min(1).max(720).default(30),
        totpCode: z.string().optional(),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    if (body.data.decision === 'approved') {
      if (!requireStepUpTotp(auth.account, req, body.data.totpCode, reply)) return;
      unlockReq.status = 'approved';
      unlockReq.grantedMinutes = body.data.grantedMinutes;
      unlockReq.expiresAtIso = new Date(
        Date.now() + body.data.grantedMinutes * 60 * 1000,
      ).toISOString();
    } else {
      unlockReq.status = 'denied';
    }
    unlockReq.resolvedBy = auth.account.id;
    unlockReq.resolvedAtIso = new Date().toISOString();

    await store.resolveUnlockRequest(unlockReq);
    await store.appendAudit({
      actorAccountId: auth.account.id,
      groupId: group.id,
      action: `unlock_request.${unlockReq.status}`,
      details: {
        requestId: unlockReq.id,
        deviceId: unlockReq.deviceId,
        target: unlockReq.target,
        grantedMinutes: unlockReq.grantedMinutes,
      },
    });

    const device = await store.getDevice(unlockReq.deviceId);
    if (device) {
      const updatedBundle = await compileBundleForDevice(device, group);
      broadcastToDevice(device.id, 'unlock_request.resolved', {
        unlockRequest: unlockReq,
        policyBundle: updatedBundle,
      });
    }

    return { unlockRequest: unlockReq };
  });

  app.get('/devices/:deviceId/offline-code', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    if (!auth.claims.totpVerified) {
      return reply.code(403).send({
        error: 'TOTP_SESSION_REQUIRED',
        message: 'Sign in or verify TOTP before generating an Offline Unlock Code.',
      });
    }
    const { deviceId } = req.params as { deviceId: string };
    const device = await store.getDevice(deviceId);
    if (!device) return reply.code(404).send({ error: 'Device not found' });

    const group = await requireGroupAccess(auth.account, device.groupId, reply);
    if (!group) return;

    const code = generateOfflineUnlockCode(device.offlineUnlockSecretHex, device.id);
    await store.appendAudit({
      actorAccountId: auth.account.id,
      groupId: group.id,
      action: 'device.offline_code_generated',
      details: { deviceId: device.id },
    });

    return { deviceId: device.id, offlineUnlockCode: code, validForSeconds: 300 };
  });

  // --- Routers & CGNAT Collision Detection ---
  app.post('/groups/:groupId/routers', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const body = z
      .object({
        label: z.string().min(1),
        vendorHint: z.string().optional(),
        ddnsHostname: z.string().optional(),
      })
      .safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const router = await store.createRouter({
      id: crypto.randomUUID(),
      groupId: group.id,
      label: body.data.label,
      vendorHint: body.data.vendorHint,
      ddnsHostname: body.data.ddnsHostname,
      cgnatCollisionWarning: false,
      createdAtIso: new Date().toISOString(),
    });

    return reply.code(201).send({
      router,
      dohEndpoint: `https://dns.kurowall.local/dns-query/${group.dohToken}`,
      dotHostname: `${group.dohToken}.dns.kurowall.local`,
    });
  });

  app.get('/groups/:groupId/apple-dns-profile', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId } = req.params as { groupId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const dnsHost = process.env.DNS_DOMAIN ?? 'dns.kurowall.local';
    const dohUrl = `https://${dnsHost}/dns-query/${group.dohToken}`;
    const safeGroupName = group.name.replace(/[<>&"']/g, '');

    const mobileconfig = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>${dohUrl}</string>
      </dict>
      <key>PayloadDisplayName</key>
      <string>KuroWall DNS (${safeGroupName})</string>
      <key>PayloadIdentifier</key>
      <string>com.kurowall.dns.${group.id}</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>${crypto.randomUUID()}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>KuroWall Encrypted DNS — ${safeGroupName}</string>
  <key>PayloadIdentifier</key>
  <string>com.kurowall.profile.${group.id}</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${crypto.randomUUID()}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
    reply.header('Content-Type', 'application/x-apple-aspen-config');
    reply.header(
      'Content-Disposition',
      `attachment; filename="kurowall-${group.id}.mobileconfig"`,
    );
    return reply.send(mobileconfig);
  });

  app.post('/groups/:groupId/routers/:routerId/heartbeat', async (req, reply) => {
    const auth = await requireAccountAuth(req, reply);
    if (!auth) return;
    const { groupId, routerId } = req.params as { groupId: string; routerId: string };
    const group = await requireGroupAccess(auth.account, groupId, reply);
    if (!group) return;

    const existing = await store.getRouter(routerId);
    if (!existing || existing.groupId !== group.id) {
      return reply.code(404).send({ error: 'Router not found' });
    }

    const body = z.object({ ipv4: z.string().ip({ version: 'v4' }) }).safeParse(req.body);
    if (!body.success) return reply.code(400).send({ error: body.error.flatten() });

    const { router, collidingGroupIds } = await store.updateRouterHeartbeatAndDetectCollisions(
      group.id,
      routerId,
      body.data.ipv4,
      new Date().toISOString(),
    );

    for (const collidingGroupId of collidingGroupIds) {
      broadcastToGroupAdmins(collidingGroupId, 'router.cgnat_warning', {
        ipv4: body.data.ipv4,
      });
    }

    await syncGroupPolicyToEdge(group);

    return {
      router,
      cgnatCollisionWarning: router.cgnatCollisionWarning,
      recommendation: router.cgnatCollisionWarning
        ? 'Shared ISP CGNAT IPv4 detected across multiple groups. Use DoH/DoT URLs, WireGuard, or rely on on-device KuroGuard agents.'
        : null,
    };
  });

  return { app, store, publicKeyPem: keyPair.publicKeyPem };
}
