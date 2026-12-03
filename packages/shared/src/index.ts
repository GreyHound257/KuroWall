export type Role = 'superdev' | 'group_admin' | 'member';

export type GroupType = 'family' | 'workgroup';

export type Platform = 'android' | 'windows' | 'router' | 'ios' | 'macos';

export type EnrollmentTier = 'standard' | 'strict_mdm' | 'dns_only';

export type OperationalMode = 'normal' | 'study_work_only' | 'bedtime_lockdown';

/**
 * Policy precedence from highest (1) to lowest (5):
 * 1. Superdev Hard-Lock
 * 2. Active Mode
 * 3. Device Override
 * 4. Member Template & Shared Quotas
 * 5. Group Baseline (Router / Family default)
 */
export type PolicyLayer =
  | 'superdev_hard_lock'
  | 'active_mode'
  | 'device_override'
  | 'member_template'
  | 'group_baseline';

export type RuleType =
  | 'app_block'
  | 'app_allow'
  | 'service_pack_block'
  | 'domain_block'
  | 'domain_allow'
  | 'cname_safesearch'
  | 'schedule'
  | 'time_quota';

export interface InstalledAppInfo {
  packageId: string;
  displayName: string;
  version?: string;
  isSystemApp?: boolean;
}

export interface DeviceTelemetryPayload {
  deviceId: string;
  platform: Platform;
  enrollmentTier: EnrollmentTier;
  osVersion: string;
  hardwareModel: string;
  activeIp?: string;
  networkType?: 'wifi' | 'cellular' | 'ethernet' | 'unknown';
  automaticTimeLocked: boolean;
  tamperStatus: 'healthy' | 'warning' | 'tampered';
  installedApps: InstalledAppInfo[];
  reportedAtIso: string;
}

export interface SignedPolicyBundle {
  bundleVersion: number;
  deviceId: string;
  memberId?: string;
  groupId: string;
  activeMode: OperationalMode;
  superdevHardLocked: boolean;
  blockedAppIds: string[];
  allowedAppIds: string[];
  blockedDomains: string[];
  allowedDomains: string[];
  cnameOverrides: Record<string, string>;
  dailyQuotaMinutesByTarget: Record<string, number>;
  issuedAtIso: string;
  expiresAtIso: string;
  signature: string;
}

export interface UnlockApprovalPayload {
  requestId: string;
  deviceId: string;
  targetIdentifier: string;
  durationMinutes: number;
  verificationMethod: 'totp_online' | 'offline_unlock_code';
}
