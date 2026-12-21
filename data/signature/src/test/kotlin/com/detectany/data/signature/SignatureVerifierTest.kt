package com.detectany.data.signature

import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.util.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Verify Ed25519 interoperability on the host. See SignatureVerifierDeviceTest for device coverage.
 */
class SignatureVerifierTest {

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private class JdkKey(val encoded: ByteArray, val priv: PrivateKey)

    private fun jdkKey(): JdkKey = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        .let { JdkKey(it.public.encoded, it.private) }

    private fun jdkSign(priv: PrivateKey, message: ByteArray): ByteArray =
        Signature.getInstance("Ed25519").apply {
            initSign(priv)
            update(message)
        }.sign()

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** RFC 8410 key encoding with a 32-byte raw key. */
    private fun spki(rawKey: ByteArray): ByteArray = hex("302a300506032b6570032100") + rawKey

    private fun ByteArray.flipped(index: Int): ByteArray = copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }

    @Test
    fun rfc8032TestVectorsVerify() {
        // RFC 8032 section 7.1, test 2.
        val vectors = listOf(
            Triple(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            Triple(
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        )
        for ((publicKey, message, signature) in vectors) {
            val verifier = SignatureVerifier(b64(spki(hex(publicKey))))
            assertTrue(verifier.verify(hex(message), b64(hex(signature))), "Expected the RFC 8032 vector to pass")
            assertFalse(verifier.verify(hex(message) + byteArrayOf(0), b64(hex(signature))), "Reject the message with an extra byte")
            assertFalse(verifier.verify(hex(message), b64(hex(signature).flipped(0))), "Reject a one-bit change to the signature")
        }
    }

    @Test
    fun jdkSignedMessagesVerifyAndTamperingDoesNot() {
        repeat(8) { round ->
            val key = jdkKey()
            val verifier = SignatureVerifier(b64(key.encoded))
            for (size in listOf(0, 1, 32, 1_000, 200_000)) {
                val message = Random.nextBytes(size)
                val signature = b64(jdkSign(key.priv, message))
                assertTrue(verifier.verify(message, signature), "Accept the JDK signature (round=$round size=$size)")
                if (size > 0) assertFalse(verifier.verify(message.flipped(size / 2), signature), "Reject the modified message")
                assertFalse(verifier.verify(message, b64(jdkSign(key.priv, message).flipped(31))), "Reject the modified signature")
            }
            val other = jdkKey()
            assertFalse(verifier.verify(ByteArray(0), b64(jdkSign(other.priv, ByteArray(0)))), "Reject a signature from another signer")
        }
    }

    @Test
    fun envelopeSignaturesVerifyThroughTheStore() {
        val key = jdkKey()
        val base = BundledSignatureDb.db.version
        val store = SignatureStore(verifier = SignatureVerifier(b64(key.encoded)))
        val payload = BundledSignatureDb.db.copy(version = base + 1)
        val signature = b64(jdkSign(key.priv, UpdateCodec.payloadBytes(payload)))
        assertTrue(store.apply(SignedUpdate(base + 1, null, payload, signature)) is ApplyResult.Applied)
        val forged = SignedUpdate(base + 2, null, payload.copy(version = base + 2), signature)
        val rejected = store.apply(forged)
        assertTrue(rejected is ApplyResult.Rejected && rejected.reason.contains("signature"), rejected.toString())
        assertEquals(base + 1, store.current().version)
    }

    @Test
    fun keysThatAreNotEd25519AreRejectedAtConstruction() {
        val ec = KeyPairGenerator.getInstance("EC").genKeyPair().public.encoded
        assertFailsWith<IllegalArgumentException> { SignatureVerifier(b64(ec)) }
        assertFailsWith<IllegalArgumentException> { SignatureVerifier("not base64!") }
        val ed = jdkKey().encoded
        assertFailsWith<IllegalArgumentException> { SignatureVerifier(b64(ed.copyOf(ed.size - 1))) }
        assertFailsWith<IllegalArgumentException> { SignatureVerifier(b64(ed + byteArrayOf(0))) }
    }

    @Test
    fun malformedSignaturesFailClosed() {
        val key = jdkKey()
        val verifier = SignatureVerifier(b64(key.encoded))
        val message = "m".toByteArray()
        val good = jdkSign(key.priv, message)
        assertFalse(verifier.verify(message, "not base64!"))
        assertFalse(verifier.verify(message, b64(good.copyOf(63))))
        assertFalse(verifier.verify(message, b64(good + byteArrayOf(0))))
    }
}
