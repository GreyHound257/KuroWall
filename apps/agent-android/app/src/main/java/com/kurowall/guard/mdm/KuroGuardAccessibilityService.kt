package com.kurowall.guard.mdm

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import com.kurowall.guard.policy.PolicyCacheStore
import com.kurowall.guard.policy.PolicyEvaluator
import com.kurowall.guard.ui.MainActivity

/**
 * Monitors foreground window transitions to enforce KuroWall app blocks and daily quotas.
 */
class KuroGuardAccessibilityService : AccessibilityService() {

    private lateinit var cacheStore: PolicyCacheStore

    override fun onServiceConnected() {
        super.onServiceConnected()
        cacheStore = PolicyCacheStore(applicationContext)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val packageName = event.packageName?.toString() ?: return

        val bundle = cacheStore.loadCachedBundle() ?: return
        val localUsage = QuotaTracker.getTodayUsageMinutes(applicationContext)
        val blocked = PolicyEvaluator.shouldBlockApp(
            packageId = packageName,
            bundle = bundle,
            localQuotaUsageMinutes = localUsage,
            offlineUnlockUntilMs = cacheStore.offlineUnlockUntilMs,
        )

        if (blocked) {
            performGlobalAction(GLOBAL_ACTION_HOME)
            val blockScreen = Intent(applicationContext, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                putExtra("blocked_target", packageName)
            }
            startActivity(blockScreen)
        }
    }

    override fun onInterrupt() {}
}
