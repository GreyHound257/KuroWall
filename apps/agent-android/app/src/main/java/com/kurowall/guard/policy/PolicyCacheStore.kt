package com.kurowall.guard.policy

import android.content.Context
import com.kurowall.guard.model.SignedPolicyBundle
import com.kurowall.guard.security.BundleSignatureVerifier

class PolicyCacheStore(context: Context) {
    private val prefs = context.getSharedPreferences("kurowall_guard_prefs", Context.MODE_PRIVATE)

    var serverUrl: String
        get() = prefs.getString("server_url", "http://10.0.2.2:4000") ?: "http://10.0.2.2:4000"
        set(value) = prefs.edit().putString("server_url", value.trimEnd('/')).apply()

    var deviceId: String?
        get() = prefs.getString("device_id", null)
        set(value) = prefs.edit().putString("device_id", value).apply()

    var deviceToken: String?
        get() = prefs.getString("device_token", null)
        set(value) = prefs.edit().putString("device_token", value).apply()

    var offlineSecretHex: String?
        get() = prefs.getString("offline_secret_hex", null)
        set(value) = prefs.edit().putString("offline_secret_hex", value).apply()

    var signingPublicKeyPem: String?
        get() = prefs.getString("signing_public_key_pem", null)
        set(value) = prefs.edit().putString("signing_public_key_pem", value).apply()

    var offlineUnlockUntilMs: Long
        get() = prefs.getLong("offline_unlock_until_ms", 0L)
        set(value) = prefs.edit().putLong("offline_unlock_until_ms", value).apply()

    fun saveVerifiedBundle(rawJson: String): Boolean {
        val pubKey = signingPublicKeyPem ?: return false
        val parsed = runCatching { SignedPolicyBundle.fromJson(rawJson) }.getOrNull() ?: return false
        if (!BundleSignatureVerifier.verify(parsed, pubKey)) {
            return false
        }
        prefs.edit().putString("cached_bundle_json", rawJson).apply()
        return true
    }

    fun loadCachedBundle(): SignedPolicyBundle? {
        val raw = prefs.getString("cached_bundle_json", null) ?: return null
        val pubKey = signingPublicKeyPem ?: return null
        val parsed = runCatching { SignedPolicyBundle.fromJson(raw) }.getOrNull() ?: return null
        return if (BundleSignatureVerifier.verify(parsed, pubKey)) parsed else null
    }
}
