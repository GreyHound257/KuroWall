package com.kurowall.guard.security

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Verifies 8-digit rotating Offline Unlock Codes using the same HMAC-SHA256
 * algorithm as KuroWall Core (apps/api) and KuroWall Admin (apps/admin-mobile).
 */
object OfflineUnlockVerifier {
    fun generateCode(
        deviceOfflineSecretHex: String,
        deviceId: String,
        timestampMs: Long = System.currentTimeMillis(),
        periodSec: Long = 300L,
    ): String {
        val step = (timestampMs / 1000L) / periodSec
        val keyBytes = hexToBytes(deviceOfflineSecretHex)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        val digest = mac.doFinal("$deviceId:$step".toByteArray(StandardCharsets.UTF_8))

        val unsigned = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xFFFFFFFFL
        val numeric = unsigned % 100_000_000L
        return numeric.toString().padStart(8, '0')
    }

    fun verifyCode(
        deviceOfflineSecretHex: String,
        deviceId: String,
        code: String,
        timestampMs: Long = System.currentTimeMillis(),
        windowSteps: Int = 1,
        periodSec: Long = 300L,
    ): Boolean {
        val normalized = code.trim()
        if (!normalized.matches(Regex("^\\d{8}$"))) return false

        for (delta in -windowSteps..windowSteps) {
            val candidate = generateCode(
                deviceOfflineSecretHex,
                deviceId,
                timestampMs + delta * periodSec * 1000L,
                periodSec,
            )
            if (MessageDigest.isEqual(
                    candidate.toByteArray(StandardCharsets.UTF_8),
                    normalized.toByteArray(StandardCharsets.UTF_8),
                )
            ) {
                return true
            }
        }
        return false
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
