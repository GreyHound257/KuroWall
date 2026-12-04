package com.kurowall.guard.telemetry

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import com.kurowall.guard.mdm.KuroGuardDeviceAdminReceiver
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

object TelemetryCollector {

    fun buildTelemetryJson(context: Context, deviceId: String): String {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val isDeviceOwner = dpm.isDeviceOwnerApp(context.packageName)
        val autoTimeLocked = Settings.Global.getInt(context.contentResolver, Settings.Global.AUTO_TIME, 0) == 1

        val pm = context.packageManager
        val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val appsArray = JSONArray()
        for (app in installed) {
            val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val label = pm.getApplicationLabel(app)?.toString() ?: app.packageName
            appsArray.put(
                JSONObject().apply {
                    put("packageId", app.packageName)
                    put("displayName", label)
                    put("isSystemApp", isSystem)
                },
            )
        }

        val networkType = detectNetworkType(context)
        val adminActive = dpm.isAdminActive(ComponentName(context, KuroGuardDeviceAdminReceiver::class.java))

        return JSONObject().apply {
            put("deviceId", deviceId)
            put("platform", "android")
            put("enrollmentTier", if (isDeviceOwner) "strict_mdm" else "standard")
            put("osVersion", Build.VERSION.RELEASE ?: "unknown")
            put("hardwareModel", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("networkType", networkType)
            put("automaticTimeLocked", autoTimeLocked)
            put("tamperStatus", if (adminActive || isDeviceOwner) "healthy" else "warning")
            put("installedApps", appsArray)
            put("reportedAtIso", Instant.now().toString())
        }.toString()
    }

    private fun detectNetworkType(context: Context): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return "unknown"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "unknown"
        }
    }
}
