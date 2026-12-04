package com.kurowall.guard

import com.kurowall.guard.model.OperationalMode
import com.kurowall.guard.model.SignedPolicyBundle
import com.kurowall.guard.security.BundleSignatureVerifier
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64

class BundleSignatureVerifierTest {

    @Test
    fun `verifies valid Ed25519 policy bundle and rejects tampered bundle`() {
        val gen = Ed25519KeyPairGenerator()
        gen.init(Ed25519KeyGenerationParameters(SecureRandom()))
        val kp = gen.generateKeyPair()
        val priv = kp.private as Ed25519PrivateKeyParameters
        val pub = kp.public as Ed25519PublicKeyParameters

        val spkiBytes = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub).encoded
        val pem = "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getEncoder().encodeToString(spkiBytes) +
            "\n-----END PUBLIC KEY-----"

        val unsigned = SignedPolicyBundle(
            bundleVersion = 1,
            deviceId = "dev-1",
            memberId = "mem-1",
            groupId = "grp-1",
            activeMode = OperationalMode.NORMAL,
            superdevHardLocked = false,
            zeroTrustAllowlistOnly = false,
            lockdownActive = false,
            blockedAppIds = listOf("com.roblox.client"),
            allowedAppIds = emptyList(),
            blockedDomains = listOf("rbxcdn.com"),
            allowedDomains = emptyList(),
            cnameOverrides = mapOf("google.com" to "forcesafesearch.google.com"),
            dailyQuotaMinutesByTarget = mapOf("com.roblox.client" to 30),
            quotaUsedMinutesByTarget = mapOf("com.roblox.client" to 10),
            issuedAtIso = "2026-12-04T09:00:00.000Z",
            expiresAtIso = "2026-12-11T09:00:00.000Z",
            signature = "",
        )

        val payloadBytes = BundleSignatureVerifier.canonicalPayload(unsigned)
            .toByteArray(StandardCharsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, priv)
        signer.update(payloadBytes, 0, payloadBytes.size)
        val sigB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.generateSignature())

        val signed = unsigned.copy(signature = sigB64Url)
        assertTrue(BundleSignatureVerifier.verify(signed, pem))

        val tampered = signed.copy(blockedAppIds = emptyList())
        assertFalse(BundleSignatureVerifier.verify(tampered, pem))
    }
}
