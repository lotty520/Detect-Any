package com.detectany.compat.platform.net

import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Verify host-specific pins in addition to platform trust.
 */
class GooglePinsTest {

    private fun certs(resource: String): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        javaClass.classLoader!!.getResourceAsStream(resource)!!.use {
            return cf.generateCertificates(it).filterIsInstance<X509Certificate>()
        }
    }

    private fun pinnerPins() =
        SecureChannel.platformPinned(GooglePins.forAndroidGoogleApis()).newClient().certificatePinner

    @Test
    fun pinsAreExactlyTheGtsRootsPublicKeys() {
        val roots = certs("pki/gts_roots.pem")
        assertEquals(4, roots.size)
        assertEquals(roots.map { SpkiPins.of(it) }.toSet(), GooglePins.GTS_ROOT_SPKI.toSet())
        assertEquals("android.googleapis.com", GooglePins.HOST_ANDROID_GOOGLEAPIS)
    }

    @Test
    fun liveGoogleChainIsTrustedAndSatisfiesPinning() {
        // The matching pin may belong to a certificate above the leaf.
        val chain = certs("pki/googleapis_chain.pem")
        assertEquals(3, chain.size)
        pinnerPins().check(GooglePins.HOST_ANDROID_GOOGLEAPIS, chain) // Both trust and pin checks should succeed.
    }

    @Test
    fun trustedChainFromAnotherCaFailsPinning() {
        // A platform-trusted chain can fail the host pin constraint.
        val foreign = certs("pki/foreign_chain_github.pem")
        assertEquals(3, foreign.size)
        val ex = assertFailsWith<SSLPeerUnverifiedException> {
            pinnerPins().check(GooglePins.HOST_ANDROID_GOOGLEAPIS, foreign)
        }
        val message = ex.message.orEmpty()
        assertTrue(message.contains("Certificate pinning failure!"), "Expected pin comparison to fail after chain cleanup: $message")
        assertTrue(!message.contains("Failed to find a trusted cert"), "The platform should trust the fixture chain: $message")
    }

    @Test
    fun pinsOnlyApplyToThePinnedHost() {
        // Other hosts do not inherit these pins.
        pinnerPins().check("www.github.com", certs("pki/foreign_chain_github.pem"))
    }
}
