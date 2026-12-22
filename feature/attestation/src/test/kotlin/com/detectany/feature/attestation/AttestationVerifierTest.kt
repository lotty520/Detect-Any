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
import java.security.MessageDigest
import java.security.PublicKey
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

    private fun genCa(expired: Boolean = false, provisioning: Boolean = false): Pair<X509Certificate, java.security.PrivateKey> {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair()
        val now = Date()
        val b = JcaX509v3CertificateBuilder(
            X500Name("CN=attest-test-root"), BigInteger(64, SecureRandom()),
            Date(now.time - 7200_000L), Date(now.time + if (expired) -3600_000L else 3600_000L),
            X500Name("CN=attest-test-root"), kp.public,
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        if (provisioning) b.addExtension(
            org.bouncycastle.asn1.ASN1ObjectIdentifier(KeyDescriptionParser.PROVISIONING_OID), false, byteArrayOf(1),
        )
        return JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))) to kp.private
    }

    private fun genLeaf(
        issuer: X509Certificate,
        issuerKey: java.security.PrivateKey,
        serial: BigInteger = BigInteger(64, SecureRandom()),
        extension: ByteArray? = null,
        subject: String = "CN=attested-key",
        ca: Boolean = false,
        expired: Boolean = false,
        subjectKey: PublicKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair().public,
    ): X509Certificate {
        val now = Date()
        val b = JcaX509v3CertificateBuilder(
            X500Name(issuer.subjectX500Principal.name), serial,
            Date(now.time - 7200_000L), Date(now.time + if (expired) -3600_000L else 3600_000L),
            X500Name(subject), subjectKey,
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

    /** Synthetic negative reference. No device certificates or private issuer material in fixtures. */
    private inner class SoftwareFixture(intermediateExtension: ByteArray? = null) {
        val ca = genCa()
        val root = ca.first
        val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.genKeyPair()
        val intermediate = genLeaf(root, ca.second, extension = intermediateExtension, ca = true,
            subject = "CN=software-intermediate", expired = true, subjectKey = keys.public)
        val nonce = "nonce-123".toByteArray()
        val pkg = "com.detectany.app"
        val signer = ByteArray(32)
        private fun fingerprint(cert: X509Certificate) = MessageDigest.getInstance("SHA-256")
            .digest(cert.encoded).joinToString("") { "%02x".format(it) }
        val validator = AttestationVerifier(
            listOf(genCa().first),
            SoftwareAttestationChain(fingerprint(intermediate), fingerprint(root)),
        )

        fun chain(ext: ByteArray? = hwExt, wrongSignature: Boolean = false) = listOf(
            genLeaf(intermediate, if (wrongSignature) ca.second else keys.private, extension = ext),
            intermediate, root,
        )

        fun claim(chain: List<X509Certificate>, challenge: ByteArray? = nonce, name: String? = pkg,
                  digest: ByteArray? = signer, v: AttestationVerifier = validator): KeyDescriptionParser.SecurityLevel? {
            val result = v.verify(chain, challenge, name, expectedSignerDigest = digest)
            assertTrue(result is AttestationVerifier.Verdict.Rejected)
            return result.softwareRootClaim
        }
    }

    @Test
    fun knownSoftwareChainExplainsOnlyBoundHardwareClaims() = with(SoftwareFixture()) {
        val hardware = chain()
        assertEquals(KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT, claim(hardware))
        for (level in listOf(KeyDescriptionParser.SecurityLevel.STRONGBOX, KeyDescriptionParser.SecurityLevel.SOFTWARE)) {
            val ext = KeyDescriptionParser.buildTestExtension(
                nonce, level, true, KeyDescriptionParser.VerifiedBootState.VERIFIED, packageName = pkg,
            )
            assertEquals(level.takeUnless { it == KeyDescriptionParser.SecurityLevel.SOFTWARE }, claim(chain(ext)))
        }
        assertEquals(null, claim(hardware, challenge = null))
        assertEquals(null, claim(hardware, challenge = byteArrayOf(1)))
        assertEquals(null, claim(hardware, name = null))
        assertEquals(null, claim(hardware, name = "another.app"))
        assertEquals(null, claim(hardware, digest = null))
        assertEquals(null, claim(hardware, digest = ByteArray(32) { 1 }))
    }

    @Test
    fun namesLengthExpiryAndUnrelatedIssuersAreInsufficient() = with(SoftwareFixture()) {
        val hardware = chain()
        assertEquals(null, claim(hardware, v = verifier))
        assertEquals(null, claim(hardware, v = AttestationVerifier(emptyList())))
        assertEquals(null, claim(hardware.dropLast(1)))
        assertEquals(null, claim(hardware.reversed()))
        assertEquals(null, claim(hardware.dropLast(1) + genCa().first))
        val renewed = genLeaf(root, ca.second, ca = true, subject = "CN=software-intermediate",
            expired = true, subjectKey = keys.public)
        assertEquals(null, claim(listOf(hardware.first(), renewed, root)))
        assertEquals(null, claim(chain(wrongSignature = true)))
        assertEquals(null, claim(chain(null)))
        assertEquals(null, claim(chain(byteArrayOf(0x30, 0))))
        with(SoftwareFixture(hwExt)) {
            assertEquals(null, claim(chain()))
        }
    }

    @Test
    fun rejectedSoftwareChainKeepsOneUnattributedFindingAndCrlCoverage() = with(SoftwareFixture()) {
        val hardware = chain()
        var cleanupCount = 0
        val client = object : AttestationSource {
            override fun attest() = AttestationSource.Result(nonce, hardware)
            override fun cleanup() { cleanupCount++ }
        }
        for (live in listOf(true, false)) {
            val service = AttestationService(
                client = client, verifier = validator, firstApiLevel = { 34 },
                ownPackageName = pkg, ownSignerDigest = { signer },
                crl = CrlStore(fetcher = {
                    if (!live) error("offline")
                    """{"entries":{}}""" to 600L
                }, fetchWaitMs = 2000),
                crossInput = AttestationVerifier.CrossInput(claimedPatchLevelYymm = 202601),
            )
            val result = AttestationCollector(service).collect(
                com.detectany.core.model.ScanInput(com.detectany.core.model.ScanTier.L3, 35, 35, "6.1", "arm64-v8a"),
            )
            assertEquals("DEGRADED", result.status.name)
            assertEquals("rejected", result.meta["chain"])
            assertEquals("spoof_suspected", result.meta["attest"])
            assertEquals(if (live) "live" else "unavailable", result.meta["crl"])
            val finding = result.findings.single()
            assertEquals("attest.software_root_hardware_claim", finding.ruleId)
            assertEquals("C", finding.confidence.name)
            assertEquals(null, finding.framework)
            assertTrue(finding.detail.contains("TEE") && finding.raw.isEmpty())
        }
        assertEquals(2, cleanupCount)
    }

    @Test
    fun parsesKeyDescriptionFields() {
        val (root, rootKey) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, rootKey, extension = hwExt)
        val r = v.verify(listOf(leaf, root), expectedChallenge = "nonce-123".toByteArray(), expectedPackageName = "com.detectany.app", expectedSignerDigest = ByteArray(32))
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
        // The intermediate is closer to the trust anchor than the leaf.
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
        assertTrue(r is AttestationVerifier.Verdict.Rejected && r.reason.contains("challenge"))
        val nearest = v.verify(listOf(leaf, inter, root), expectedChallenge = "other".toByteArray())
        assertTrue(nearest is AttestationVerifier.Verdict.SoftwareBacked)
    }

    @Test
    fun renewedRsaAnchorValidatesOnlyTheMatchingOldRootAndValidChildren() {
        val (renewed, key) = genCa()
        val (other, otherKey) = genCa()
        val v = AttestationVerifier(listOf(renewed))
        val name = renewed.subjectX500Principal.name
        fun oldRoot(subject: String = name, issuerKey: java.security.PrivateKey = key, ca: Boolean = true) =
            genLeaf(renewed, issuerKey, subject = subject, ca = ca, expired = true, subjectKey = renewed.publicKey)
        val old = oldRoot()
        val leaf = genLeaf(old, key, extension = hwExt)
        val chain = listOf(leaf, old)
        assertTrue(v.verify(chain) is AttestationVerifier.Verdict.Trusted)
        assertTrue(v.verify(chain, revokedSerials = setOf(old.serialNumber.toString(16))) is AttestationVerifier.Verdict.Revoked)
        assertTrue(v.verify(chain, expectedChallenge = byteArrayOf(0)) is AttestationVerifier.Verdict.Rejected)
        for (invalid in listOf(
            oldRoot(issuerKey = otherKey), oldRoot(subject = "CN=other"), oldRoot(ca = false),
            genLeaf(other, otherKey, subject = name, ca = true, expired = true, subjectKey = other.publicKey),
        )) {
            assertTrue(v.verify(listOf(leaf, invalid)) is AttestationVerifier.Verdict.Rejected)
        }
        val expired = genLeaf(old, key, extension = hwExt, expired = true)
        val wrongSignature = genLeaf(old, otherKey, extension = hwExt)
        val expiredIntermediate = genLeaf(old, key, subject = "CN=intermediate", ca = true, expired = true,
            subjectKey = other.publicKey)
        val child = genLeaf(expiredIntermediate, otherKey, extension = hwExt)
        for (invalid in listOf(listOf(old), listOf(expired, old), listOf(wrongSignature, old),
            listOf(child, expiredIntermediate, old))) {
            assertTrue(v.verify(invalid) is AttestationVerifier.Verdict.Rejected)
        }
    }

    @Test
    fun expiredLegacyAnchorCannotExcuseInvalidChildren() {
        val (root, key) = genCa(expired = true)
        val v = AttestationVerifier(listOf(root))
        val good = genLeaf(root, key, extension = hwExt)
        val expired = genLeaf(root, key, extension = hwExt, expired = true)
        val wrongKey = genLeaf(root, genCa().second, extension = hwExt)
        assertTrue(v.verify(listOf(good, root)) is AttestationVerifier.Verdict.Trusted)
        assertTrue(v.verify(listOf(good)) is AttestationVerifier.Verdict.Trusted)
        for (chain in listOf(listOf(root), listOf(expired, root), listOf(wrongKey, root))) {
            assertTrue(v.verify(chain) is AttestationVerifier.Verdict.Rejected)
        }
    }

    @Test
    fun provisioningMustImmediatelyPrecedeAttestationFromRoot() {
        val (root, key) = genCa(provisioning = true)
        val leaf = genLeaf(root, key, extension = hwExt)
        val unrelated = genLeaf(root, key)
        assertEquals(leaf, KeyDescriptionParser.parseFirstFromChain(listOf(leaf, root))?.first)
        assertEquals(null, KeyDescriptionParser.parseFirstFromChain(listOf(leaf, unrelated, root)))
    }

    @Test
    fun packageAndSignerAreBothRequired() {
        val (root, key) = genCa()
        val v = AttestationVerifier(listOf(root))
        val leaf = genLeaf(root, key, extension = hwExt)
        fun bound(cert: X509Certificate, signer: ByteArray?) = v.verify(
            listOf(cert, root), expectedPackageName = "com.detectany.app", expectedSignerDigest = signer,
        )
        for (digest in listOf(null, ByteArray(31), ByteArray(32) { 1 })) {
            assertTrue(bound(leaf, digest) is AttestationVerifier.Verdict.Rejected)
        }
        for (pkg in listOf(null, "com.detectany.app")) {
            val ext = KeyDescriptionParser.buildTestExtension(
                "n".toByteArray(), KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT,
                true, KeyDescriptionParser.VerifiedBootState.VERIFIED, packageName = pkg, signerDigest = null,
            )
            assertTrue(bound(genLeaf(root, key, extension = ext), ByteArray(32)) is AttestationVerifier.Verdict.Rejected)
        }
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
        assertEquals(listOf("bootloader_lock_mismatch"), anomalies.map { it.kind })
        for (state in listOf(null, "orange", "unknown")) {
            assertTrue(v.crossCheck(d, AttestationVerifier.CrossInput.fromSystem(null, "0", null, state)).isEmpty())
        }
        val claims = AttestationVerifier.CrossInput.fromSystem(null, "1", null, "green")
        assertEquals(setOf("verified_boot_state", "bootloader_lock_mismatch"),
            v.crossCheck(d, claims).map { it.kind }.toSet())
    }

    @Test
    fun suspiciousOutcomesRetainCoverageWithoutProductAttribution() {
        val (root, key) = genCa()
        val nonce = "nonce-123".toByteArray()
        val leaf = genLeaf(root, key, serial = BigInteger("abcd", 16), extension = hwExt)
        val source = object : AttestationSource {
            override fun attest() = AttestationSource.Result(nonce, listOf(leaf, root))
            override fun cleanup() = Unit
        }
        for (live in listOf(false, true)) {
            val service = AttestationService(
                client = source, verifier = AttestationVerifier(listOf(root)),
                crl = CrlStore(fetcher = {
                    if (!live) error("offline")
                    """{"entries":{"abcd":{"status":"REVOKED"}}}""" to 600L
                }, fetchWaitMs = 2000),
                firstApiLevel = { 34 }, ownPackageName = "com.detectany.app",
                ownSignerDigest = { ByteArray(32) },
                crossInput = AttestationVerifier.CrossInput(claimedPatchLevelYymm = 202601),
            )
            val result = AttestationCollector(service).collect(
                com.detectany.core.model.ScanInput(com.detectany.core.model.ScanTier.L3, 35, 35, "6.1", "arm64-v8a"),
            )
            assertEquals("spoof_suspected", result.meta["attest"])
            assertEquals(if (live) "live" else "unavailable", result.meta["crl"])
            assertEquals(if (live) "OK" else "DEGRADED", result.status.name)
            val finding = result.findings.single()
            assertEquals(if (live) "attest.keybox_revoked" else "attest.cross.patch_level_future", finding.ruleId)
            assertEquals(null, finding.framework)
            assertTrue(finding.raw.isEmpty())
        }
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
