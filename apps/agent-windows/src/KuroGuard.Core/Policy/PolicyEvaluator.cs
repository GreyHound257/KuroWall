using KuroGuard.Core.Models;

namespace KuroGuard.Core.Policy;

public static class PolicyEvaluator
{
    private static readonly HashSet<string> EssentialProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "kuroguard",
        "kuroguard.exe",
        "kuroguard.service",
        "kuroguard.service.exe",
        "svchost.exe",
        "explorer.exe",
        "dwm.exe",
        "csrss.exe",
        "lsass.exe",
        "services.exe",
    };

    public static bool ShouldBlockExecutable(
        string executableNameOrPath,
        SignedPolicyBundle? bundle,
        IReadOnlyDictionary<string, int>? localQuotaMinutes = null,
        long offlineUnlockUntilMs = 0L,
        long? nowMs = null)
    {
        if (bundle is null) return false;
        var exeName = Path.GetFileName(executableNameOrPath).Trim();
        if (string.IsNullOrEmpty(exeName)) return false;
        if (EssentialProcesses.Contains(exeName)) return false;

        var currentMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (currentMs < offlineUnlockUntilMs && !bundle.SuperdevHardLocked)
            return false;

        bool isAllowed = bundle.AllowedAppIds.Any(a => MatchesApp(exeName, a));
        bool isBlocked = bundle.BlockedAppIds.Any(b => MatchesApp(exeName, b));

        if (bundle.LockdownActive || bundle.ActiveMode == "bedtime_lockdown")
            return !isAllowed;

        if (bundle.ZeroTrustAllowlistOnly || bundle.ActiveMode == "study_work_only")
            return isBlocked || !isAllowed;

        if (isBlocked) return true;

        foreach (var kv in bundle.DailyQuotaMinutesByTarget)
        {
            if (!MatchesApp(exeName, kv.Key)) continue;
            var serverUsed = bundle.QuotaUsedMinutesByTarget.GetValueOrDefault(kv.Key, 0);
            var localDelta = localQuotaMinutes?.GetValueOrDefault(kv.Key, 0) ?? 0;
            if (serverUsed + localDelta >= kv.Value) return true;
        }

        return false;
    }

    public static bool ShouldBlockDomain(
        string rawDomain,
        SignedPolicyBundle? bundle,
        long offlineUnlockUntilMs = 0L,
        long? nowMs = null)
    {
        if (bundle is null) return false;
        var currentMs = nowMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (currentMs < offlineUnlockUntilMs && !bundle.SuperdevHardLocked)
            return false;

        var domain = rawDomain.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(domain)) return false;

        int blockLen = LongestSuffixMatch(domain, bundle.BlockedDomains);
        int allowLen = LongestSuffixMatch(domain, bundle.AllowedDomains);

        if (bundle.LockdownActive || bundle.ActiveMode == "bedtime_lockdown")
            return allowLen <= blockLen;

        if (bundle.ZeroTrustAllowlistOnly || bundle.ActiveMode == "study_work_only")
        {
            if (blockLen >= allowLen && blockLen > 0) return true;
            return allowLen == 0;
        }

        return blockLen > allowLen;
    }

    private static bool MatchesApp(string exeName, string ruleTarget)
    {
        var normalized = Path.GetFileName(ruleTarget).Trim();
        return string.Equals(exeName, normalized, StringComparison.OrdinalIgnoreCase)
            || string.Equals(Path.GetFileNameWithoutExtension(exeName), Path.GetFileNameWithoutExtension(normalized), StringComparison.OrdinalIgnoreCase);
    }

    private static int LongestSuffixMatch(string domain, IEnumerable<string> patterns)
    {
        int best = 0;
        foreach (var raw in patterns)
        {
            var pat = raw.Trim().TrimEnd('.').ToLowerInvariant();
            if (pat.StartsWith("*.", StringComparison.Ordinal))
                pat = pat[2..];
            if (string.IsNullOrEmpty(pat)) continue;

            if (domain == pat || domain.EndsWith("." + pat, StringComparison.Ordinal))
            {
                if (pat.Length > best) best = pat.Length;
            }
        }
        return best;
    }
}
