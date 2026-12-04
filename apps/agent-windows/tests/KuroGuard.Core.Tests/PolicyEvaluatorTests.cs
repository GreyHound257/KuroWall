using KuroGuard.Core.Models;
using KuroGuard.Core.Policy;
using Xunit;

namespace KuroGuard.Core.Tests;

public sealed class PolicyEvaluatorTests
{
    private static SignedPolicyBundle CreateBundle(string mode = "normal", bool hardLocked = false) => new()
    {
        BundleVersion = 1,
        DeviceId = "dev-win-1",
        GroupId = "grp-1",
        ActiveMode = mode,
        SuperdevHardLocked = hardLocked,
        ZeroTrustAllowlistOnly = mode == "study_work_only",
        LockdownActive = mode == "bedtime_lockdown",
        BlockedAppIds = ["RobloxPlayerBeta.exe"],
        AllowedAppIds = ["Teams.exe"],
        BlockedDomains = ["roblox.com", "rbxcdn.com"],
        AllowedDomains = ["khanacademy.org", "apis.roblox.com"],
        DailyQuotaMinutesByTarget = new Dictionary<string, int> { ["steam.exe"] = 30 },
        QuotaUsedMinutesByTarget = new Dictionary<string, int> { ["steam.exe"] = 20 },
    };

    [Fact]
    public void EnforcesExecutableBlocks_Quotas_Domains_AndOfflineUnlock()
    {
        var bundle = CreateBundle();
        Assert.True(PolicyEvaluator.ShouldBlockExecutable(@"C:\Games\RobloxPlayerBeta.exe", bundle));
        Assert.False(PolicyEvaluator.ShouldBlockExecutable("kuroguard.exe", bundle));

        Assert.False(PolicyEvaluator.ShouldBlockExecutable("steam.exe", bundle, new Dictionary<string, int> { ["steam.exe"] = 5 }));
        Assert.True(PolicyEvaluator.ShouldBlockExecutable("steam.exe", bundle, new Dictionary<string, int> { ["steam.exe"] = 10 }));

        Assert.True(PolicyEvaluator.ShouldBlockDomain("gamejoin.roblox.com", bundle));
        Assert.False(PolicyEvaluator.ShouldBlockDomain("apis.roblox.com", bundle));

        // Offline unlock bypasses normal blocks, never Superdev Hard-Lock
        Assert.False(PolicyEvaluator.ShouldBlockExecutable("RobloxPlayerBeta.exe", bundle, offlineUnlockUntilMs: 5000L, nowMs: 1000L));
        var locked = CreateBundle(hardLocked: true);
        Assert.True(PolicyEvaluator.ShouldBlockExecutable("RobloxPlayerBeta.exe", locked, offlineUnlockUntilMs: 5000L, nowMs: 1000L));
    }

    [Fact]
    public void StudyMode_EnforcesZeroTrustAllowlist()
    {
        var study = CreateBundle(mode: "study_work_only");
        Assert.False(PolicyEvaluator.ShouldBlockExecutable("Teams.exe", study));
        Assert.True(PolicyEvaluator.ShouldBlockExecutable("discord.exe", study));
        Assert.False(PolicyEvaluator.ShouldBlockDomain("www.khanacademy.org", study));
        Assert.True(PolicyEvaluator.ShouldBlockDomain("twitch.tv", study));
    }
}
