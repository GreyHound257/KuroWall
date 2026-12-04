package com.kurowall.guard

import com.kurowall.guard.security.OfflineUnlockVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OfflineUnlockVerifierTest {

    @Test
    fun `verifies matching 8-digit code and rejects wrong device or code`() {
        val secretHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val deviceId = "6b9f74e8-0f5a-4d3b-9c88-112233445566"
        val nowMs = 1_760_000_123_000L

        val code = OfflineUnlockVerifier.generateCode(secretHex, deviceId, nowMs)
        assertEquals(8, code.length)
        assertTrue(OfflineUnlockVerifier.verifyCode(secretHex, deviceId, code, nowMs))
        assertFalse(OfflineUnlockVerifier.verifyCode(secretHex, "wrong-device", code, nowMs))
        assertFalse(OfflineUnlockVerifier.verifyCode(secretHex, deviceId, "00000000", nowMs))
    }
}
