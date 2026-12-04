using System.Text.Json.Serialization;

namespace KuroGuard.Core.Models;

public sealed class SignedPolicyBundle
{
    [JsonPropertyName("bundleVersion")]
    public int BundleVersion { get; set; }

    [JsonPropertyName("deviceId")]
    public string DeviceId { get; set; } = string.Empty;

    [JsonPropertyName("memberId")]
    public string? MemberId { get; set; }

    [JsonPropertyName("groupId")]
    public string GroupId { get; set; } = string.Empty;

    [JsonPropertyName("activeMode")]
    public string ActiveMode { get; set; } = "normal";

    [JsonPropertyName("superdevHardLocked")]
    public bool SuperdevHardLocked { get; set; }

    [JsonPropertyName("zeroTrustAllowlistOnly")]
    public bool ZeroTrustAllowlistOnly { get; set; }

    [JsonPropertyName("lockdownActive")]
    public bool LockdownActive { get; set; }

    [JsonPropertyName("blockedAppIds")]
    public List<string> BlockedAppIds { get; set; } = [];

    [JsonPropertyName("allowedAppIds")]
    public List<string> AllowedAppIds { get; set; } = [];

    [JsonPropertyName("blockedDomains")]
    public List<string> BlockedDomains { get; set; } = [];

    [JsonPropertyName("allowedDomains")]
    public List<string> AllowedDomains { get; set; } = [];

    [JsonPropertyName("cnameOverrides")]
    public Dictionary<string, string> CnameOverrides { get; set; } = [];

    [JsonPropertyName("dailyQuotaMinutesByTarget")]
    public Dictionary<string, int> DailyQuotaMinutesByTarget { get; set; } = [];

    [JsonPropertyName("quotaUsedMinutesByTarget")]
    public Dictionary<string, int> QuotaUsedMinutesByTarget { get; set; } = [];

    [JsonPropertyName("issuedAtIso")]
    public string IssuedAtIso { get; set; } = string.Empty;

    [JsonPropertyName("expiresAtIso")]
    public string ExpiresAtIso { get; set; } = string.Empty;

    [JsonPropertyName("signature")]
    public string Signature { get; set; } = string.Empty;
}

public sealed class InstalledAppInfo
{
    [JsonPropertyName("packageId")]
    public string PackageId { get; set; } = string.Empty;

    [JsonPropertyName("displayName")]
    public string DisplayName { get; set; } = string.Empty;

    [JsonPropertyName("isSystemApp")]
    public bool IsSystemApp { get; set; }
}

public sealed class DeviceTelemetryPayload
{
    [JsonPropertyName("deviceId")]
    public string DeviceId { get; set; } = string.Empty;

    [JsonPropertyName("platform")]
    public string Platform { get; set; } = "windows";

    [JsonPropertyName("enrollmentTier")]
    public string EnrollmentTier { get; set; } = "strict_mdm";

    [JsonPropertyName("osVersion")]
    public string OsVersion { get; set; } = Environment.OSVersion.VersionString;

    [JsonPropertyName("hardwareModel")]
    public string HardwareModel { get; set; } = Environment.MachineName;

    [JsonPropertyName("networkType")]
    public string NetworkType { get; set; } = "ethernet";

    [JsonPropertyName("automaticTimeLocked")]
    public bool AutomaticTimeLocked { get; set; }

    [JsonPropertyName("tamperStatus")]
    public string TamperStatus { get; set; } = "healthy";

    [JsonPropertyName("installedApps")]
    public List<InstalledAppInfo> InstalledApps { get; set; } = [];

    [JsonPropertyName("reportedAtIso")]
    public string ReportedAtIso { get; set; } = DateTime.UtcNow.ToString("O");
}
