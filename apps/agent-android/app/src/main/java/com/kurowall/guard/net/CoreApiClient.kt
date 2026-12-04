package com.kurowall.guard.net

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

object CoreApiClient {

    data class EnrollResult(
        val deviceId: String,
        val deviceToken: String,
        val offlineUnlockSecretHex: String,
        val bundleSigningPublicKeyPem: String,
        val initialPolicyBundleJson: String,
    )

    fun enroll(serverUrl: String, inviteToken: String, deviceName: String): EnrollResult {
        val payload = JSONObject().apply {
            put("inviteToken", inviteToken)
            put("deviceName", deviceName)
            put("platform", "android")
        }
        val resp = postJson("$serverUrl/enroll", payload.toString(), null)
        val obj = JSONObject(resp)
        return EnrollResult(
            deviceId = obj.getString("deviceId"),
            deviceToken = obj.getString("deviceToken"),
            offlineUnlockSecretHex = obj.getString("offlineUnlockSecretHex"),
            bundleSigningPublicKeyPem = obj.getString("bundleSigningPublicKeyPem"),
            initialPolicyBundleJson = obj.getJSONObject("initialPolicyBundle").toString(),
        )
    }

    fun uploadTelemetry(serverUrl: String, deviceId: String, deviceToken: String, bodyJson: String) {
        postJson("$serverUrl/devices/$deviceId/telemetry", bodyJson, deviceToken)
    }

    fun fetchPolicy(serverUrl: String, deviceId: String, deviceToken: String): String {
        val conn = (URL("$serverUrl/devices/$deviceId/policy").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 5000
            readTimeout = 5000
            setRequestProperty("X-Device-Token", deviceToken)
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = BufferedReader(InputStreamReader(stream)).use { it.readText() }
        if (code !in 200..299) error("Policy fetch failed ($code): $text")
        return JSONObject(text).getJSONObject("policyBundle").toString()
    }

    fun reportQuotaUsage(
        serverUrl: String,
        deviceId: String,
        deviceToken: String,
        target: String,
        deltaMinutes: Int,
    ) {
        val payload = JSONObject().apply {
            put("target", target)
            put("usedMinutesDelta", deltaMinutes)
        }
        postJson("$serverUrl/devices/$deviceId/quota-usage", payload.toString(), deviceToken)
    }

    fun requestUnlock(
        serverUrl: String,
        deviceId: String,
        deviceToken: String,
        target: String,
        reason: String,
    ) {
        val payload = JSONObject().apply {
            put("target", target)
            put("reason", reason)
        }
        postJson("$serverUrl/devices/$deviceId/unlock-requests", payload.toString(), deviceToken)
    }

    private fun postJson(urlStr: String, jsonBody: String, deviceToken: String?): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 5000
            readTimeout = 5000
            setRequestProperty("Content-Type", "application/json")
            if (deviceToken != null) {
                setRequestProperty("X-Device-Token", deviceToken)
            }
        }
        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(jsonBody) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = BufferedReader(InputStreamReader(stream)).use { it.readText() }
        if (code !in 200..299) error("HTTP $code: $text")
        return text
    }
}
