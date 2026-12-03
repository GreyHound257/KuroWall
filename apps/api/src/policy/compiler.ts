import {
  POLICY_LAYER_PRECEDENCE,
  type CompiledGroupDnsRules,
  type KuroPackRecord,
  type OperationalMode,
  type PolicyLayer,
  type PolicyRuleRecord,
  type SignedPolicyBundle,
} from '@kurowall/shared';
import { signPolicyBundle } from '../security/crypto.ts';

export interface ActiveUnlockGrant {
  target: string;
  expiresAtIso: string;
}

export interface CompileDevicePolicyInput {
  bundleVersion: number;
  groupId: string;
  memberId?: string | null;
  deviceId: string;
  activeMode: OperationalMode;
  superdevHardLocked: boolean;
  rules: PolicyRuleRecord[];
  kuroPacksBySlug: Record<string, KuroPackRecord>;
  memberSharedQuotasMinutes?: Record<string, number>;
  memberUsedMinutesToday?: Record<string, number>;
  activeUnlockGrants?: ActiveUnlockGrant[];
  privateKeyPem: string;
  now?: Date;
}

type Decision = 'allow' | 'block';

function sortByPrecedence(rules: PolicyRuleRecord[]): PolicyRuleRecord[] {
  const rank = new Map<PolicyLayer, number>(
    POLICY_LAYER_PRECEDENCE.map((layer, index) => [layer, index]),
  );
  // Process lowest priority first so higher-priority layers overwrite lower ones.
  return [...rules]
    .filter((r) => r.enabled)
    .sort((a, b) => (rank.get(b.layer) ?? 99) - (rank.get(a.layer) ?? 99));
}

function isRuleApplicableToDevice(
  rule: PolicyRuleRecord,
  deviceId: string,
  memberId?: string | null,
): boolean {
  if (rule.deviceId) return rule.deviceId === deviceId;
  if (rule.memberId) return Boolean(memberId && rule.memberId === memberId);
  return true;
}

function resolveDomainsForPack(
  target: string,
  kuroPacksBySlug: Record<string, KuroPackRecord>,
): string[] {
  const pack = kuroPacksBySlug[target];
  return pack ? pack.domains : [];
}

/**
 * Compiles effective rules for a specific KuroGuard device using the 5-tier precedence:
 * Superdev Hard-Lock -> Active Mode -> Device Override -> Member Template & Quotas -> Group Baseline
 */
export function compileDevicePolicy(input: CompileDevicePolicyInput): SignedPolicyBundle {
  const now = input.now ?? new Date();
  const applicableRules = sortByPrecedence(
    input.rules.filter((r) => isRuleApplicableToDevice(r, input.deviceId, input.memberId)),
  );

  const appDecisions = new Map<string, { decision: Decision; layer: PolicyLayer }>();
  const domainDecisions = new Map<string, { decision: Decision; layer: PolicyLayer }>();
  const cnameOverrides: Record<string, string> = {};
  const dailyQuotaMinutesByTarget: Record<string, number> = {
    ...(input.memberSharedQuotasMinutes ?? {}),
  };

  for (const rule of applicableRules) {
    switch (rule.ruleType) {
      case 'app_block':
        appDecisions.set(rule.target, { decision: 'block', layer: rule.layer });
        break;
      case 'app_allow':
        appDecisions.set(rule.target, { decision: 'allow', layer: rule.layer });
        break;
      case 'domain_block':
        domainDecisions.set(rule.target.toLowerCase(), { decision: 'block', layer: rule.layer });
        break;
      case 'domain_allow':
        domainDecisions.set(rule.target.toLowerCase(), { decision: 'allow', layer: rule.layer });
        break;
      case 'service_pack_block': {
        for (const domain of resolveDomainsForPack(rule.target, input.kuroPacksBySlug)) {
          domainDecisions.set(domain.toLowerCase(), { decision: 'block', layer: rule.layer });
        }
        break;
      }
      case 'cname_safesearch': {
        const cnameTarget =
          typeof rule.payload?.cnameTarget === 'string' ? rule.payload.cnameTarget : '';
        if (cnameTarget) {
          cnameOverrides[rule.target.toLowerCase()] = cnameTarget.toLowerCase();
        }
        break;
      }
      case 'time_quota': {
        const minutes =
          typeof rule.payload?.dailyMinutes === 'number' ? rule.payload.dailyMinutes : undefined;
        if (minutes !== undefined && minutes >= 0) {
          dailyQuotaMinutesByTarget[rule.target] = minutes;
        }
        break;
      }
      case 'schedule':
        break;
    }
  }

  // Enforce shared Member daily quotas across all enrolled devices unless Superdev Hard-Lock already decided.
  const quotaUsed = input.memberUsedMinutesToday ?? {};
  for (const [target, limitMinutes] of Object.entries(dailyQuotaMinutesByTarget)) {
    const used = quotaUsed[target] ?? 0;
    if (used >= limitMinutes) {
      const existingApp = appDecisions.get(target);
      if (!existingApp || existingApp.layer !== 'superdev_hard_lock') {
        appDecisions.set(target, { decision: 'block', layer: 'member_template' });
      }
      for (const packDomain of resolveDomainsForPack(target, input.kuroPacksBySlug)) {
        const key = packDomain.toLowerCase();
        const existingDomain = domainDecisions.get(key);
        if (!existingDomain || existingDomain.layer !== 'superdev_hard_lock') {
          domainDecisions.set(key, { decision: 'block', layer: 'member_template' });
        }
      }
    }
  }

  // Apply active timed unlock grants ("Ask for 30 mins"), never overriding Superdev Hard-Lock.
  for (const grant of input.activeUnlockGrants ?? []) {
    if (Date.parse(grant.expiresAtIso) <= now.getTime()) continue;
    const existingApp = appDecisions.get(grant.target);
    if (!existingApp || existingApp.layer !== 'superdev_hard_lock') {
      appDecisions.set(grant.target, { decision: 'allow', layer: 'device_override' });
    }
    const domainKey = grant.target.toLowerCase();
    const existingDomain = domainDecisions.get(domainKey);
    if (!existingDomain || existingDomain.layer !== 'superdev_hard_lock') {
      domainDecisions.set(domainKey, { decision: 'allow', layer: 'device_override' });
    }
    for (const packDomain of resolveDomainsForPack(grant.target, input.kuroPacksBySlug)) {
      const key = packDomain.toLowerCase();
      const existingPackDomain = domainDecisions.get(key);
      if (!existingPackDomain || existingPackDomain.layer !== 'superdev_hard_lock') {
        domainDecisions.set(key, { decision: 'allow', layer: 'device_override' });
      }
    }
  }

  const blockedAppIds: string[] = [];
  const allowedAppIds: string[] = [];
  for (const [appId, entry] of appDecisions.entries()) {
    if (entry.decision === 'block') blockedAppIds.push(appId);
    else allowedAppIds.push(appId);
  }

  const blockedDomains: string[] = [];
  const allowedDomains: string[] = [];
  for (const [domain, entry] of domainDecisions.entries()) {
    if (entry.decision === 'block') blockedDomains.push(domain);
    else allowedDomains.push(domain);
  }

  const expiresAt = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);

  return signPolicyBundle(
    {
      bundleVersion: input.bundleVersion,
      deviceId: input.deviceId,
      memberId: input.memberId ?? null,
      groupId: input.groupId,
      activeMode: input.activeMode,
      superdevHardLocked: input.superdevHardLocked,
      zeroTrustAllowlistOnly: input.activeMode === 'study_work_only',
      lockdownActive: input.activeMode === 'bedtime_lockdown',
      blockedAppIds: blockedAppIds.sort(),
      allowedAppIds: allowedAppIds.sort(),
      blockedDomains: blockedDomains.sort(),
      allowedDomains: allowedDomains.sort(),
      cnameOverrides,
      dailyQuotaMinutesByTarget,
      quotaUsedMinutesByTarget: { ...quotaUsed },
      issuedAtIso: now.toISOString(),
      expiresAtIso: expiresAt.toISOString(),
    },
    input.privateKeyPem,
  );
}

/**
 * Compiles group-level DNS rules for KuroDNS (stored in Redis for routers and DNS-only devices).
 */
export function compileGroupDnsRules(input: {
  groupId: string;
  dohToken: string;
  activeMode: OperationalMode;
  superdevHardLocked: boolean;
  rules: PolicyRuleRecord[];
  kuroPacksBySlug: Record<string, KuroPackRecord>;
  now?: Date;
}): CompiledGroupDnsRules {
  const now = input.now ?? new Date();
  const baselineAndModeRules = sortByPrecedence(
    input.rules.filter((r) => !r.deviceId && !r.memberId),
  );

  const domainDecisions = new Map<string, Decision>();
  const cnameOverrides: Record<string, string> = {};

  for (const rule of baselineAndModeRules) {
    if (rule.ruleType === 'domain_block') {
      domainDecisions.set(rule.target.toLowerCase(), 'block');
    } else if (rule.ruleType === 'domain_allow') {
      domainDecisions.set(rule.target.toLowerCase(), 'allow');
    } else if (rule.ruleType === 'service_pack_block') {
      for (const d of resolveDomainsForPack(rule.target, input.kuroPacksBySlug)) {
        domainDecisions.set(d.toLowerCase(), 'block');
      }
    } else if (rule.ruleType === 'cname_safesearch') {
      const cnameTarget =
        typeof rule.payload?.cnameTarget === 'string' ? rule.payload.cnameTarget : '';
      if (cnameTarget) {
        cnameOverrides[rule.target.toLowerCase()] = cnameTarget.toLowerCase();
      }
    }
  }

  const blockedDomains: string[] = [];
  const allowedDomains: string[] = [];
  for (const [domain, decision] of domainDecisions.entries()) {
    if (decision === 'block') blockedDomains.push(domain);
    else allowedDomains.push(domain);
  }

  return {
    groupId: input.groupId,
    dohToken: input.dohToken,
    activeMode: input.activeMode,
    superdevHardLocked: input.superdevHardLocked,
    zeroTrustAllowlistOnly: input.activeMode === 'study_work_only',
    lockdownActive: input.activeMode === 'bedtime_lockdown',
    blockedDomains: blockedDomains.sort(),
    allowedDomains: allowedDomains.sort(),
    cnameOverrides,
    compiledAtIso: now.toISOString(),
  };
}
