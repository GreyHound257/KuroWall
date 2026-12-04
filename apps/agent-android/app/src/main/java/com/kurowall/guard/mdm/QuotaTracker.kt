package com.kurowall.guard.mdm

import android.app.usage.UsageStatsManager
import android.content.Context
import java.util.Calendar

object QuotaTracker {

    /**
     * Queries today's foreground minutes per package using Android UsageStatsManager.
     */
    fun getTodayUsageMinutes(context: Context): Map<String, Int> {
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
            ?: return emptyMap()

        val startOfDay = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 0)
            set(Calendar.MINUTE, 0)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }.timeInMillis

        val stats = usm.queryUsageStats(
            UsageStatsManager.INTERVAL_DAILY,
            startOfDay,
            System.currentTimeMillis(),
        ) ?: return emptyMap()

        val result = mutableMapOf<String, Int>()
        for (entry in stats) {
            val mins = (entry.totalTimeInForeground / 60_000L).toInt()
            if (mins > 0) {
                result[entry.packageName] = (result[entry.packageName] ?: 0) + mins
            }
        }
        return result
    }
}
