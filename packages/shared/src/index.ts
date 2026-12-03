import { z } from 'zod';

export const RoleSchema = z.enum(['superdev', 'group_admin', 'member']);
export type Role = z.infer<typeof RoleSchema>;

export const GroupTypeSchema = z.enum(['family', 'workgroup']);
export type GroupType = z.infer<typeof GroupTypeSchema>;

export const PlatformSchema = z.enum(['android', 'windows', 'router', 'ios', 'macos']);
export type Platform = z.infer<typeof PlatformSchema>;

export const EnrollmentTierSchema = z.enum(['standard', 'strict_mdm', 'dns_only']);
export type EnrollmentTier = z.infer<typeof EnrollmentTierSchema>;

export const OperationalModeSchema = z.enum([
  'normal',
  'study_work_only',
  'bedtime_lockdown',
]);
export type OperationalMode = z.infer<typeof OperationalModeSchema>;

/**
 * Policy precedence from highest (1) to lowest (5):
 * 1. Superdev Hard-Lock
 * 2. Active Mode
 * 3. Device Override
 * 4. Member Template & Shared Quotas
 * 5. Group Baseline (Router / Family default)
 */
export const PolicyLayerSchema = z.enum([
  'superdev_hard_lock',
  'active_mode',
  'device_override',
  'member_template',
  'group_baseline',
]);
export type PolicyLayer = z.infer<typeof PolicyLayerSchema>;

export const POLICY_LAYER_PRECEDENCE: readonly PolicyLayer[] = [
  'superdev_hard_lock',
  'active_mode',
  'device_override',
  'member_template',
  'group_baseline',
] as const;

export const RuleTypeSchema = z.enum([
  'app_block',
  'app_allow',
  'service_pack_block',
  'domain_block',
  'domain_allow',
  'cname_safesearch',
  'schedule',
  'time_quota',
]);
export type RuleType = z.infer<typeof RuleTypeSchema>;

export const InstalledAppInfoSchema = z.object({
  packageId: z.string().min(1),
  displayName: z.string().min(1),
  version: z.string().optional(),
  isSystemApp: z.boolean().optional(),
});
export type InstalledAppInfo = z.infer<typeof InstalledAppInfoSchema>;

export const DeviceTelemetryPayloadSchema = z.object({
  deviceId: z.string().uuid(),
  platform: PlatformSchema,
  enrollmentTier: EnrollmentTierSchema,
  osVersion: z.string().min(1),
  hardwareModel: z.string().min(1),
  activeIp: z.string().optional(),
  networkType: z.enum(['wifi', 'cellular', 'ethernet', 'unknown']).optional(),
  automaticTimeLocked: z.boolean(),
  tamperStatus: z.enum(['healthy', 'warning', 'tampered']),
  installedApps: z.array(InstalledAppInfoSchema).default([]),
  reportedAtIso: z.string().datetime(),
});
export type DeviceTelemetryPayload = z.infer<typeof DeviceTelemetryPayloadSchema>;

export interface PolicyRuleRecord {
  id: string;
  groupId: string;
  memberId?: string | null;
  deviceId?: string | null;
  layer: PolicyLayer;
  ruleType: RuleType;
  target: string;
  payload: Record<string, unknown>;
  enabled: boolean;
}

export interface KuroPackRecord {
  id: string;
  slug: string;
  displayName: string;
  domains: string[];
  updatedBy?: string | null;
  updatedAtIso: string;
}

export interface SignedPolicyBundle {
  bundleVersion: number;
  deviceId: string;
  memberId?: string | null;
  groupId: string;
  activeMode: OperationalMode;
  superdevHardLocked: boolean;
  zeroTrustAllowlistOnly: boolean;
  lockdownActive: boolean;
  blockedAppIds: string[];
  allowedAppIds: string[];
  blockedDomains: string[];
  allowedDomains: string[];
  cnameOverrides: Record<string, string>;
  dailyQuotaMinutesByTarget: Record<string, number>;
  quotaUsedMinutesByTarget: Record<string, number>;
  issuedAtIso: string;
  expiresAtIso: string;
  signature: string;
}

export interface CompiledGroupDnsRules {
  groupId: string;
  dohToken: string;
  activeMode: OperationalMode;
  superdevHardLocked: boolean;
  zeroTrustAllowlistOnly: boolean;
  lockdownActive: boolean;
  blockedDomains: string[];
  allowedDomains: string[];
  cnameOverrides: Record<string, string>;
  compiledAtIso: string;
}

export const UnlockApprovalPayloadSchema = z.object({
  requestId: z.string().uuid(),
  deviceId: z.string().uuid(),
  targetIdentifier: z.string().min(1),
  durationMinutes: z.number().int().min(1).max(720),
  verificationMethod: z.enum(['totp_online', 'offline_unlock_code']),
});
export type UnlockApprovalPayload = z.infer<typeof UnlockApprovalPayloadSchema>;
