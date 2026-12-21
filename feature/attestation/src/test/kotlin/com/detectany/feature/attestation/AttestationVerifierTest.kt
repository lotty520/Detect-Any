package com.detectany.feature.attestation

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Exercise verification against synthetic chains and challenges.
 */
class AttestationVerifierTest {

    private val verifier = AttestationVerifier(listOf(genCa().first))

    // Certificate chain fixtures.

    private class Ca(cert: X509Certificate, key: java.security.PrivateKey) {
        val cert = cert
        val key = key
    }

    private fun genCa(): Pair<X509Certificate, java.security.PrivateKey> {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair()
        val now = Date()
        val b = JcaX509v3CertificateBuilder(
            X500Name("CN=attest-test-root"), BigInteger(64, SecureRandom()), now, Date(now.time + 3600_000L),
            X500Name("CN=attest-test-root"), kp.public,
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        return JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))) to kp.private
    }

    private fun genLeaf(
        issuer: X509Certificate,
        issuerKey: java.security.PrivateKey,
        serial: BigInteger = BigInteger(64, SecureRandom()),
        extension: ByteArray? = null,
        subject: String = "CN=attested-key",
        ca: Boolean = false,
    ): X509Certificate {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair()
        val now = Date()
        val b = JcaX509v3CertificateBuilder(
            X500Name(issuer.subjectX500Principal.name), serial, now, Date(now.time + 3600_000L),
            X500Name(subject), kp.public,
        )
        b.addExtension(
            Extension.subjectAlternativeName, false,
            GeneralNames(arrayOf(GeneralName(GeneralName.dNSName, "localhost"))),
        )
        if (ca) b.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        extension?.let { b.addExtension(org.bouncycastle.asn1.x509.Extension(org.bouncycastle.asn1.ASN1ObjectIdentifier(KeyDescriptionParser.EXTENSION_OID), false, org.bouncycastle.asn1.DEROctetString(it))) }
        return JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withRSA").build(issuerKey)))
    }

    private val hwExt = KeyDescriptionParser.buildTestExtension(
        challenge = "nonce-123".toByteArray(),
        securityLevel = KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT,
        deviceLocked = true,
        bootState = KeyDescriptionParser.VerifiedBootState.VERIFIED,
        packageName = "com.detectany.app",
        osPatchLevel = 202610,
    )

    // Parse the extension.

    @Test
    fun parsesKeyDescriptionFields() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(listOf(leaf, root), expectedChallenge = "nonce-123".toByteArray(), expectedPackageName = "com.detectany.app")
        assertTrue(r is AttestationVerifier.Verdict.Trusted, r.toString())
        val d = (r as AttestationVerifier.Verdict.Trusted).description
        assertEquals(KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT, d.attestationSecurityLevel)
        assertTrue(d.rootOfTrust!!.deviceLocked)
        assertEquals(KeyDescriptionParser.VerifiedBootState.VERIFIED, d.rootOfTrust.verifiedBootState)
        assertEquals(256, d.keySize)
        assertEquals(202610, d.osPatchLevel)
        assertEquals(listOf("com.detectany.app"), d.attestationApplicationId!!.packageNames)
    }

    // Verify valid and invalid chains.

    @Test
    fun revokedSerialVector() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val serial = BigInteger("aabbccdd", 16)
        val leaf = genLeaf(root, rootKey, serial = serial, extension = hwExt)
        val r = v.verify(listOf(leaf, root), revokedSerials = setOf(serial.toString(16)))
        assertTrue(r is AttestationVerifier.Verdict.Revoked, r.toString())
        assertEquals("aabbccdd", (r as AttestationVerifier.Verdict.Revoked).serialHex)
    }

    @Test
    fun softwareChainVector() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val swExt = KeyDescriptionParser.buildTestExtension(
            challenge = "n".toByteArray(), securityLevel = KeyDescriptionParser.SecurityLevel.SOFTWARE,
            deviceLocked = true, bootState = KeyDescriptionParser.VerifiedBootState.VERIFIED,
        )
        val leaf = genLeaf(root, rootKey, extension = swExt)
        val r = v.verify(listOf(leaf, root))
        assertTrue(r is AttestationVerifier.Verdict.SoftwareBacked, r.toString())
    }

    @Test
    fun appendedLeafVector() {
        // Reject an untrusted appended leaf containing another extension.
        val (root, rootKey) = genCa()
        val attackerCa = genCa()
        val v = AttestationVerifier(listOf(root))
        val legit = genLeaf(root, rootKey, extension = hwExt)
        val fakeExt = KeyDescriptionParser.buildTestExtension(
            challenge = "evil".toByteArray(), securityLevel = KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT,
            deviceLocked = true, bootState = KeyDescriptionParser.VerifiedBootState.VERIFIED,
        )
        val appended = genLeaf(attackerCa.first, attackerCa.second, extension = fakeExt)
        val r = v.verify(listOf(appended, legit, root))
        assertTrue(r is AttestationVerifier.Verdict.Rejected, "Reject a forged leaf appended to the chain: $r")
    }

    @Test
    fun firstExtensionOnlyIsUsed() {
        // When extensions disagree, use the first one in leaf-first order.
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val otherExt = KeyDescriptionParser.buildTestExtension(
            challenge = "other".toByteArray(), securityLevel = KeyDescriptionParser.SecurityLevel.SOFTWARE,
            deviceLocked = false, bootState = KeyDescriptionParser.VerifiedBootState.FAILED,
        )
        // The root signs an intermediate containing a second extension.
        val interKp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair()
        val now = Date()
        val interBuilder = JcaX509v3CertificateBuilder(
            X500Name(root.subjectX500Principal.name), BigInteger(64, SecureRandom()), now, Date(now.time + 3600_000L),
            X500Name("CN=attest-inter"), interKp.public,
        )
        interBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        interBuilder.addExtension(
            org.bouncycastle.asn1.x509.Extension(
                org.bouncycastle.asn1.ASN1ObjectIdentifier(KeyDescriptionParser.EXTENSION_OID), false,
                org.bouncycastle.asn1.DEROctetString(otherExt),
            ),
        )
        val inter = JcaX509CertificateConverter().getCertificate(
            interBuilder.build(JcaContentSignerBuilder("SHA256withRSA").build(rootKey)),
        )
        // The intermediate signs the leaf containing the expected extension.
        val leaf = genLeaf(inter, interKp.private, extension = hwExt)
        val r = v.verify(listOf(leaf, inter, root), expectedChallenge = "nonce-123".toByteArray())
        assertTrue(r is AttestationVerifier.Verdict.Trusted, "Use the first extension from the leaf: $r")
    }

    @Test
    fun challengeMismatchRejected() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(listOf(leaf, root), expectedChallenge = "wrong".toByteArray())
        assertTrue(r is AttestationVerifier.Verdict.Rejected && r.reason.contains("challenge"), r.toString())
    }

    @Test
    fun relayAppIdMismatchRejected() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(listOf(leaf, root), expectedChallenge = "nonce-123".toByteArray(), expectedPackageName = "com.other.app")
        assertTrue(r is AttestationVerifier.Verdict.Rejected && r.reason.contains("relay"), r.toString())
    }

    // Cross-check fields and exercise degraded outcomes.

    @Test
    fun crossCheckDetectsBootloaderLie() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val unlockedExt = KeyDescriptionParser.buildTestExtension(
            challenge = "n".toByteArray(), securityLevel = KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT,
            deviceLocked = false, bootState = KeyDescriptionParser.VerifiedBootState.UNVERIFIED,
        )
        val leaf = genLeaf(root, rootKey, extension = unlockedExt)
        val r = v.verify(listOf(leaf, root))
        val d = (r as AttestationVerifier.Verdict.Trusted).description
        val anomalies = v.crossCheck(d, AttestationVerifier.CrossInput(claimedBootloaderLocked = true))
        assertTrue(anomalies.any { it.kind == "bootloader_lock_mismatch" || it.kind == "verified_boot_state" })
    }

    @Test
    fun strongBoxCapabilityMismatch() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val sbExt = KeyDescriptionParser.buildTestExtension(
            challenge = "n".toByteArray(), securityLevel = KeyDescriptionParser.SecurityLevel.STRONGBOX,
            deviceLocked = true, bootState = KeyDescriptionParser.VerifiedBootState.VERIFIED,
        )
        val leaf = genLeaf(root, rootKey, extension = sbExt)
        val d = (v.verify(listOf(leaf, root)) as AttestationVerifier.Verdict.Trusted).description
        for (support in listOf(true, false, null)) {
            val capabilities = if (support == null) emptyMap() else mapOf("test" to support)
            val input = AttestationVerifier.CrossInput(strongBoxCapableModels = capabilities, claimedModel = "test")
            assertEquals(support == false, v.crossCheck(d, input).any { it.kind == "strongbox_capability_mismatch" })
        }
    }

    @Test
    fun crossCheckOnlyUsesValidDeviceClaims() {
        val v = AttestationVerifier(emptyList())
        val d = KeyDescriptionParser.parse(hwExt)
        val unlocked = d.copy(rootOfTrust = d.rootOfTrust!!.copy(deviceLocked = false))
        val input = AttestationVerifier.CrossInput.fromSystem("M", "1", "2026-09-05")
        assertEquals(202609, input.claimedPatchLevelYymm)
        assertEquals(setOf("bootloader_lock_mismatch", "patch_level_future"),
            v.crossCheck(unlocked, input).map { it.kind }.toSet())
        assertTrue(v.crossCheck(unlocked, AttestationVerifier.CrossInput.fromSystem("M", "0", "2026-10-01")).isEmpty())
        for (date in listOf(null, "", "2026-02-29", "2026-2-01", "2026-13-01")) {
            val unknown = AttestationVerifier.CrossInput.fromSystem(null, "unknown", date)
            assertEquals(null, unknown.claimedPatchLevelYymm)
            assertTrue(v.crossCheck(unlocked, unknown).isEmpty())
        }
        for (invalid in listOf(null, 202613, 20271001)) {
            assertTrue(v.crossCheck(d.copy(osPatchLevel = invalid), input).isEmpty())
        }
    }

    @Test
    fun noAnchorsIsRejected() {
        val v = AttestationVerifier(emptyList())
        assertTrue(v.verify(listOf(genCa().first)) is AttestationVerifier.Verdict.Rejected)
    }

    // Apply the remote provisioning policy.

    @Test
    fun rkpOnlyDeviceRejectsRsaChain() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(
            listOf(leaf, root),
            expectedChallenge = "nonce-123".toByteArray(),
            rkpPolicy = AttestationVerifier.RkpPolicy(firstApiLevel = 36),
        )
        assertTrue(r is AttestationVerifier.Verdict.Rejected, "Reject RSA chains on RKP-only devices: $r")
        assertTrue((r as AttestationVerifier.Verdict.Rejected).reason.contains("RKP"))
    }

    @Test
    fun nonRkpDeviceAcceptsRsaChain() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(
            listOf(leaf, root),
            expectedChallenge = "nonce-123".toByteArray(),
            rkpPolicy = AttestationVerifier.RkpPolicy(firstApiLevel = 35),
        )
        assertTrue(r is AttestationVerifier.Verdict.Trusted, "Accept RSA chains on devices that also support other provisioning methods: $r")
    }

    @Test
    fun nullFirstApiLevelSkipsRkpCheck() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(
            listOf(leaf, root),
            expectedChallenge = "nonce-123".toByteArray(),
            rkpPolicy = AttestationVerifier.RkpPolicy(firstApiLevel = null),
        )
        assertTrue(r is AttestationVerifier.Verdict.Trusted, "Skip the RKP check when first_api_level is unknown: $r")
    }
}
