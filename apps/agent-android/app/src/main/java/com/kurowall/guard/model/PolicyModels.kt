package com.kurowall.guard.model

import org.json.JSONArray
import org.json.JSONObject

enum class OperationalMode(val wire: String) {
    NORMAL("normal"),
    STUDY_WORK_ONLY("study_work_only"),
    BEDTIME_LOCKDOWN("bedtime_lockdown");

    companion object {
        fun fromWire(value: String): OperationalMode =
            entries.firstOrNull { it.wire == value } ?: NORMAL
    }
}

data class SignedPolicyBundle(
    val bundleVersion: Int,
    val deviceId: String,
    val memberId: String?,
    val groupId: String,
    val activeMode: OperationalMode,
    val superdevHardLocked: Boolean,
    val zeroTrustAllowlistOnly: Boolean,
    val lockdownActive: Boolean,
    val blockedAppIds: List<String>,
    val allowedAppIds: List<String>,
    val blockedDomains: List<String>,
    val allowedDomains: List<String>,
    val cnameOverrides: Map<String, String>,
    val dailyQuotaMinutesByTarget: Map<String, Int>,
    val quotaUsedMinutesByTarget: Map<String, Int>,
    val issuedAtIso: String,
    val expiresAtIso: String,
    val signature: String,
) {
    companion object {
        fun fromJson(raw: String): SignedPolicyBundle {
            val obj = JSONObject(raw)
            return SignedPolicyBundle(
                bundleVersion = obj.getInt("bundleVersion"),
                deviceId = obj.getString("deviceId"),
                memberId = if (obj.isNull("memberId")) null else obj.optString("memberId"),
                groupId = obj.getString("groupId"),
                activeMode = OperationalMode.fromWire(obj.getString("activeMode")),
                superdevHardLocked = obj.getBoolean("superdevHardLocked"),
                zeroTrustAllowlistOnly = obj.getBoolean("zeroTrustAllowlistOnly"),
                lockdownActive = obj.getBoolean("lockdownActive"),
                blockedAppIds = obj.getJSONArray("blockedAppIds").toStringList(),
                allowedAppIds = obj.getJSONArray("allowedAppIds").toStringList(),
                blockedDomains = obj.getJSONArray("blockedDomains").toStringList(),
                allowedDomains = obj.getJSONArray("allowedDomains").toStringList(),
                cnameOverrides = obj.getJSONObject("cnameOverrides").toStringMap(),
                dailyQuotaMinutesByTarget = obj.getJSONObject("dailyQuotaMinutesByTarget").toIntMap(),
                quotaUsedMinutesByTarget = obj.getJSONObject("quotaUsedMinutesByTarget").toIntMap(),
                issuedAtIso = obj.getString("issuedAtIso"),
                expiresAtIso = obj.getString("expiresAtIso"),
                signature = obj.optString("signature", ""),
            )
        }
    }
}

private fun JSONArray.toStringList(): List<String> =
    List(length()) { idx -> getString(idx) }

private fun JSONObject.toStringMap(): Map<String, String> {
    val map = mutableMapOf<String, String>()
    val it = keys()
    while (it.hasNext()) {
        val k = it.next()
        map[k] = getString(k)
    }
    return map
}

private fun JSONObject.toIntMap(): Map<String, Int> {
    val map = mutableMapOf<String, Int>()
    val it = keys()
    while (it.hasNext()) {
        val k = it.next()
        map[k] = getInt(k)
    }
    return map
}
