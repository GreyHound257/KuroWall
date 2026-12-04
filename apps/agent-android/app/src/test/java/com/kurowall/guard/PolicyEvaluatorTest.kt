package com.kurowall.guard

import com.kurowall.guard.model.OperationalMode
import com.kurowall.guard.model.SignedPolicyBundle
import com.kurowall.guard.policy.PolicyEvaluator
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyEvaluatorTest {

    private fun baseBundle(
        mode: OperationalMode = OperationalMode.NORMAL,
        hardLocked: Boolean = false,
    ) = SignedPolicyBundle(
        bundleVersion = 1,
        deviceId = "dev-1",
        memberId = "mem-1",
        groupId = "grp-1",
        activeMode = mode,
        superdevHardLocked = hardLocked,
        zeroTrustAllowlistOnly = mode == OperationalMode.STUDY_WORK_ONLY,
        lockdownActive = mode == OperationalMode.BEDTIME_LOCKDOWN,
        blockedAppIds = listOf("com.roblox.client"),
        allowedAppIds = listOf("org.khanacademy.android"),
        blockedDomains = listOf("roblox.com", "rbxcdn.com"),
        allowedDomains = listOf("khanacademy.org", "apis.roblox.com"),
        cnameOverrides = emptyMap(),
        dailyQuotaMinutesByTarget = mapOf("com.zhiliaoapp.musically" to 30),
        quotaUsedMinutesByTarget = mapOf("com.zhiliaoapp.musically" to 20),
        issuedAtIso = "2026-12-04T09:00:00.000Z",
        expiresAtIso = "2026-12-11T09:00:00.000Z",
        signature = "sig",
    )

    @Test
    fun `enforces app blocks, KuroPacks domains, shared quotas, and offline unlock`() {
        val bundle = baseBundle()
        assertTrue(PolicyEvaluator.shouldBlockApp("com.roblox.client", bundle))
        assertFalse(PolicyEvaluator.shouldBlockApp("com.kurowall.guard", bundle))

        // Shared quota (20 server + 10 local == 30 limit -> blocked)
        assertFalse(
            PolicyEvaluator.shouldBlockApp(
                "com.zhiliaoapp.musically",
                bundle,
                localQuotaUsageMinutes = mapOf("com.zhiliaoapp.musically" to 5),
            ),
        )
        assertTrue(
            PolicyEvaluator.shouldBlockApp(
                "com.zhiliaoapp.musically",
                bundle,
                localQuotaUsageMinutes = mapOf("com.zhiliaoapp.musically" to 10),
            ),
        )

        // Subdomain blocking vs explicit longer allowlist override
        assertTrue(PolicyEvaluator.shouldBlockDomain("gamejoin.roblox.com", bundle))
        assertFalse(PolicyEvaluator.shouldBlockDomain("apis.roblox.com", bundle))

        // Temporary offline unlock bypasses normal blocks when not Superdev hard-locked
        val now = 1000L
        assertFalse(PolicyEvaluator.shouldBlockApp("com.roblox.client", bundle, offlineUnlockUntilMs = 5000L, nowMs = now))

        val hardLocked = baseBundle(hardLocked = true)
        assertTrue(PolicyEvaluator.shouldBlockApp("com.roblox.client", hardLocked, offlineUnlockUntilMs = 5000L, nowMs = now))
    }

    @Test
    fun `study mode enforces zero trust allowlist`() {
        val study = baseBundle(mode = OperationalMode.STUDY_WORK_ONLY)
        assertFalse(PolicyEvaluator.shouldBlockApp("org.khanacademy.android", study))
        assertTrue(PolicyEvaluator.shouldBlockApp("com.whatsapp", study))
        assertFalse(PolicyEvaluator.shouldBlockDomain("docs.khanacademy.org", study))
        assertTrue(PolicyEvaluator.shouldBlockDomain("instagram.com", study))
    }
}
