package com.detectany.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.detectany.data.signature.SignatureVerifier
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Verify a known Ed25519 vector on Android independently of platform key generation.
 */
@RunWith(AndroidJUnit4::class)
class SignatureVerifierDeviceTest {

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun b64(bytes: ByteArray): String = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)

    @Test
    fun verifierConstructsAndVerifiesOnDevice() {
        val publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val signature = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        // RFC 8410 SubjectPublicKeyInfo.
        val spki = hex("302a300506032b6570032100") + publicKey
        val verifier = SignatureVerifier(b64(spki))

        assertTrue("Expected the RFC 8032 vector to pass", verifier.verify(ByteArray(0), b64(signature)))
        assertFalse("Reject the modified message", verifier.verify(byteArrayOf(1), b64(signature)))
    }

    @Test
    fun malformedConfiguredKeyFailsLoudlyAtConstruction() {
        try {
            SignatureVerifier("not-a-key")
            throw AssertionError("Invalid public keys must fail construction with a distinct configuration error")
        } catch (_: IllegalArgumentException) {
        }
    }
}
