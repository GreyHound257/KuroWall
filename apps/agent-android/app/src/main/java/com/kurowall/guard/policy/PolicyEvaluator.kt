package com.kurowall.guard.policy

import com.kurowall.guard.model.OperationalMode
import com.kurowall.guard.model.SignedPolicyBundle

/**
 * Pure Kotlin policy decision engine for KuroGuard Android.
 * Enforces Modes, KuroPacks/domains, app blocks, and local offline unlock windows.
 */
object PolicyEvaluator {

    private val essentialSystemPackages = setOf(
        "com.kurowall.guard",
        "com.android.systemui",
        "com.android.settings",
        "com.android.dialer",
        "com.google.android.dialer",
        "com.android.phone",
    )

    fun shouldBlockApp(
        packageId: String,
        bundle: SignedPolicyBundle?,
        localQuotaUsageMinutes: Map<String, Int> = emptyMap(),
        offlineUnlockUntilMs: Long = 0L,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (bundle == null) return false
        if (packageId in essentialSystemPackages) return false
        if (nowMs < offlineUnlockUntilMs && !bundle.superdevHardLocked) return false

        if (bundle.lockdownActive || bundle.activeMode == OperationalMode.BEDTIME_LOCKDOWN) {
            return packageId !in bundle.allowedAppIds
        }

        if (bundle.zeroTrustAllowlistOnly || bundle.activeMode == OperationalMode.STUDY_WORK_ONLY) {
            if (packageId in bundle.blockedAppIds) return true
            return packageId !in bundle.allowedAppIds
        }

        if (packageId in bundle.blockedAppIds) return true

        val limit = bundle.dailyQuotaMinutesByTarget[packageId]
        if (limit != null) {
            val serverUsed = bundle.quotaUsedMinutesByTarget[packageId] ?: 0
            val localDelta = localQuotaUsageMinutes[packageId] ?: 0
            if (serverUsed + localDelta >= limit) return true
        }
        return false
    }

    fun shouldBlockDomain(
        rawDomain: String,
        bundle: SignedPolicyBundle?,
        offlineUnlockUntilMs: Long = 0L,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (bundle == null) return false
        if (nowMs < offlineUnlockUntilMs && !bundle.superdevHardLocked) return false

        val domain = rawDomain.trim().lowercase().trimEnd('.')
        if (domain.isEmpty()) return false

        val blockLen = longestSuffixMatch(domain, bundle.blockedDomains)
        val allowLen = longestSuffixMatch(domain, bundle.allowedDomains)

        if (bundle.lockdownActive || bundle.activeMode == OperationalMode.BEDTIME_LOCKDOWN) {
            return allowLen <= blockLen
        }

        if (bundle.zeroTrustAllowlistOnly || bundle.activeMode == OperationalMode.STUDY_WORK_ONLY) {
            if (blockLen >= allowLen && blockLen > 0) return true
            return allowLen == 0
        }

        return blockLen > allowLen
    }

    private fun longestSuffixMatch(domain: String, patterns: List<String>): Int {
        var best = 0
        for (raw in patterns) {
            val pat = raw.trim().lowercase().trimEnd('.').removePrefix("*.")
            if (pat.isEmpty()) continue
            if (domain == pat || domain.endsWith(".$pat")) {
                if (pat.length > best) best = pat.length
            }
        }
        return best
    }
}
