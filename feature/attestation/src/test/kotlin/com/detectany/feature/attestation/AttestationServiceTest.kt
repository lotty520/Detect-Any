package com.detectany.feature.attestation

import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertTrue

/** Verify launch API and hardware trust degradation. */
class AttestationServiceTest {

    private class FakeSource(val result: AttestationSource.Result?) : AttestationSource {
        override fun attest(): AttestationSource.Result? = result
        var cleaned = false
        override fun cleanup() { cleaned = true }
    }

    private fun cert(): X509Certificate {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair()
        val now = Date()
        val b = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            org.bouncycastle.asn1.x500.X500Name("CN=x"), java.math.BigInteger.valueOf(7), now, Date(now.time + 3600_000L),
            org.bouncycastle.asn1.x500.X500Name("CN=x"), kp.public,
        )
        return org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(
            b.build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withRSA").build(kp.private)),
        )
    }

    private fun crl() = CrlStore(fetcher = { error("unused") })

    @Test
    fun firstApiLevelBelow26IsDegraded() {
        val service = AttestationService(
            client = FakeSource(AttestationSource.Result("n".toByteArray(), listOf(cert()))),
            verifier = AttestationVerifier(emptyList()),
            crl = crl(),
            firstApiLevel = { 24 },
        )
        val out = service.run()
        assertTrue(out is AttestationService.Outcome.Degraded, out.toString())
        assertTrue((out as AttestationService.Outcome.Degraded).reason.contains("first_api_level"))
    }

    @Test
    fun unavailableAttestationIsDegraded() {
        val service = AttestationService(
            client = FakeSource(null),
            verifier = AttestationVerifier(emptyList()),
            crl = crl(),
            firstApiLevel = { 33 },
        )
        val out = service.run()
        assertTrue(out is AttestationService.Outcome.Degraded && out.reason.contains("unavailable"), out.toString())
    }

    @Test
    fun missingSignerDegradesWithoutScoringAndCleansUp() {
        val client = FakeSource(AttestationSource.Result("n".toByteArray(), listOf(cert())))
        val outcome = AttestationService(
            client = client,
            verifier = AttestationVerifier(emptyList()),
            crl = crl(),
            firstApiLevel = { 34 },
            ownPackageName = "com.detectany.app",
            ownSignerDigest = { null },
        ).run()
        assertTrue(outcome is AttestationService.Outcome.Degraded && outcome.reason.contains("identity"))
        assertTrue(outcome.findings.isEmpty())
        assertTrue(client.cleaned)
    }

    @Test
    fun noAnchorsOnModernDeviceIsDegradedNotSpoof() {
        // Without anchors, return a degraded result rather than a spoof finding.
        val service = AttestationService(
            client = FakeSource(AttestationSource.Result("n".toByteArray(), listOf(cert()))),
            verifier = AttestationVerifier(emptyList()),
            crl = crl(),
            firstApiLevel = { 33 },
            ownPackageName = "com.detectany.app",
            ownSignerDigest = { ByteArray(32) },
        )
        val out = service.run()
        assertTrue(out is AttestationService.Outcome.Degraded && out.reason.contains("anchors"), "Expected graceful degradation without a false positive: $out")
    }
}
