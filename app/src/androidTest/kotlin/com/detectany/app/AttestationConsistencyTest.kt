package com.detectany.app

import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.PropJni
import com.detectany.feature.attestation.AttestationClient
import com.detectany.feature.attestation.AttestationSource
import com.detectany.feature.attestation.AttestationVerifier
import com.detectany.feature.attestation.CrlStore
import com.detectany.feature.attestation.HttpCrlFetcher
import com.detectany.feature.attestation.KeyDescriptionParser
import com.detectany.selfguard.SelfGuardService
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/** Run with -e attestationReview 1. Never send raw certificate data in instrumentation output. */
class AttestationConsistencyTest {
    private fun emit(line: String) {
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply { putString("attReview", line) })
    }

    private fun pathStatus(chain: List<X509Certificate>, roots: List<X509Certificate>): String {
        if (chain.size < 2) return "missing-leaf"
        val tail = chain.last()
        val exact = roots.singleOrNull { it == tail }
        val root = exact ?: roots.singleOrNull {
            it.publicKey.algorithm == "RSA" && it.publicKey == tail.publicKey &&
                it.subjectX500Principal == tail.subjectX500Principal &&
                tail.subjectX500Principal == tail.issuerX500Principal &&
                tail.notAfter.time < System.currentTimeMillis() && tail.basicConstraints >= 0
        } ?: return "unknown-anchor"
        val path = CertificateFactory.getInstance("X.509").generateCertPath(chain.dropLast(1))
        val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
            isRevocationEnabled = false // The pinned Android status list is checked separately.
        }
        return try {
            if (exact == null) {
                root.checkValidity()
                tail.verify(root.publicKey)
            }
            CertPathValidator.getInstance("PKIX").validate(path, parameters)
            if (exact != null) "valid" else "valid-renewed-rsa"
        } catch (_: GeneralSecurityException) {
            "invalid"
        }
    }

    private fun strongBoxSample(alias: String, store: KeyStore): AttestationSource.Result {
        if (Build.VERSION.SDK_INT < 28) throw GeneralSecurityException("StrongBox requires API 28")
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setIsStrongBoxBacked(true)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(spec)
            generateKeyPair()
        }
        val chain = store.getCertificateChain(alias)?.filterIsInstance<X509Certificate>().orEmpty()
        if (chain.isEmpty()) throw GeneralSecurityException("No StrongBox chain")
        return AttestationSource.Result(challenge, chain)
    }

    @Test fun compareThreeRounds() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("attestationReview") == "1")
        val expectSoftwareRoot = InstrumentationRegistry.getArguments().getString("expectSoftwareRoot") == "1"
        val expectLegacyRsa = InstrumentationRegistry.getArguments().getString("expectLegacyRsa") == "1"
        require(!(expectSoftwareRoot && expectLegacyRsa)) { "Select one attestation fixture" }
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val capture = InstrumentationRegistry.getArguments().getString("exportTestCertificates")?.let { token ->
            require(token.matches(Regex("[0-9a-f]{32}"))) { "Expected a fresh 32-character hex token" }
            File(context.cacheDir, "attestation-$token.pem")
        }
        val certificates = capture?.let { mutableListOf<X509Certificate>() }
        val factory = CertificateFactory.getInstance("X.509")
        val roots = listOf("attestation_root_rsa.pem", "attestation_root_ecdsa.pem").flatMap { name ->
            context.assets.open(name).use { factory.generateCertificates(it).filterIsInstance<X509Certificate>() }
        }
        val verifier = AttestationVerifier(roots)
        val review = if (InstrumentationRegistry.getArguments().getString("chainReview") == "1") {
            AttestationChainReview(roots, ::emit)
        } else null
        val signer = SelfGuardService.computeSignatureDigest(context)
        val firstApi = PropJni.propGet("ro.product.first_api_level")?.toIntOrNull()
        val claims = AttestationVerifier.CrossInput.fromSystem(
            Build.MODEL, PropJni.propGet("ro.boot.flash.locked"), Build.VERSION.SECURITY_PATCH,
            bootState = PropJni.propGet("ro.boot.verifiedbootstate"),
        )
        val vendorPatch = PropJni.propGet("ro.vendor.build.security_patch")?.replace("-", "")?.toIntOrNull()
        val bootState = claims.claimedBootState?.takeIf { it in setOf("green", "yellow", "orange", "red") }
        val vbmeta = PropJni.propGet("ro.boot.vbmeta.digest")
            ?.takeIf { it.matches(Regex("[0-9a-fA-F]{64}|[0-9a-fA-F]{128}")) }
            ?.chunked(2)?.map { it.toInt(16).toByte() }?.toByteArray()
        val crl = CrlStore(fetcher = HttpCrlFetcher::fetch, fetchWaitMs = 16_000L).revocation()
        val crlError = crl.reason?.let {
            if (it.startsWith("fetch still in progress")) "timeout"
            else Regex("""\(([a-zA-Z]+(?:Exception|Error))[:)]""").find(it)?.groupValues?.get(1) ?: "unknown"
        }
        emit("anchors=${roots.size} api=$firstApi boot=$bootState locked=${claims.claimedBootloaderLocked} " +
            "osMonth=${claims.claimedPatchLevelYymm} vendor=$vendorPatch vbmeta=${vbmeta != null} crl=${crl.source} error=$crlError")
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val challenges = mutableListOf<ByteArray>()
        val publicKeys = mutableListOf<ByteArray>()
        repeat(4) { round ->
            val strongBox = round == 3
            val alias = "detectany_review_${java.util.UUID.randomUUID()}"
            check(!keyStore.containsAlias(alias))
            val client = AttestationClient(alias)
            try {
                val result = if (!strongBox) {
                    checkNotNull(client.attest()) { "No attestation available" }
                } else if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
                    try {
                        strongBoxSample(alias, keyStore)
                    } catch (e: GeneralSecurityException) {
                        emit("strongBox=unavailable error=${e.javaClass.simpleName}")
                        return@repeat
                    } catch (e: ProviderException) {
                        emit("strongBox=unavailable error=${e.javaClass.simpleName}")
                        return@repeat
                    }
                } else {
                    emit("strongBox=unsupported")
                    return@repeat
                }
                val chain = result.chain
                certificates?.addAll(chain)
                val leaf = chain.first()
                val fresh = challenges.none { it.contentEquals(result.challenge) }
                val distinct = publicKeys.none { it.contentEquals(leaf.publicKey.encoded) }
                challenges.add(result.challenge)
                publicKeys.add(leaf.publicKey.encoded)
                val localSignature = Signature.getInstance("SHA256withECDSA").run {
                    initSign(keyStore.getKey(alias, null) as java.security.PrivateKey)
                    update(result.challenge)
                    sign()
                }
                val keyMatch = Signature.getInstance("SHA256withECDSA").run {
                    initVerify(leaf.publicKey)
                    update(result.challenge)
                    verify(localSignature)
                }
                val occurrences = chain.count { it.getExtensionValue(KeyDescriptionParser.EXTENSION_OID) != null }
                val parsed = checkNotNull(KeyDescriptionParser.parseFirstFromChain(chain))
                val d = parsed.second
                val id = d.attestationApplicationId
                val packageMatch = id?.packageNames?.contains(context.packageName)
                val signerMatch = id?.signatureDigests?.any { it.contentEquals(signer) }
                val challengeMatch = d.attestationChallenge.contentEquals(result.challenge)
                val revoked = if (crl.source == CrlStore.Source.UNAVAILABLE) null
                    else chain.any { it.serialNumber.toString(16).lowercase() in crl.revokedSerials }
                val verdict = verifier.verify(chain, result.challenge, context.packageName, crl.revokedSerials,
                    AttestationVerifier.RkpPolicy(firstApi), expectedSignerDigest = signer)
                val cross = verifier.crossCheck(d, claims).map { it.kind }
                review?.inspect(round + 1, chain, d, verdict)
                val claim = (verdict as? AttestationVerifier.Verdict.Rejected)?.softwareRootClaim
                val path = pathStatus(chain, roots)
                if (expectSoftwareRoot || expectLegacyRsa) {
                    val expected = if (strongBox) KeyDescriptionParser.SecurityLevel.STRONGBOX
                        else KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT
                    if (expectSoftwareRoot) {
                        assertTrue("Software chain should be rejected with the requested level", claim == expected)
                    } else {
                        assertTrue("Expected a renewed RSA anchor", path == "valid-renewed-rsa")
                        assertTrue("Expected trusted hardware chain", verdict is AttestationVerifier.Verdict.Trusted)
                        assertTrue(d.attestationSecurityLevel == expected && claim == null && revoked != true)
                        assertTrue("Unexpected attestation contradiction", cross.isEmpty())
                    }
                    assertTrue(fresh && distinct && keyMatch && challengeMatch && packageMatch == true && signerMatch == true)
                }
                val rot = d.rootOfTrust
                val bootHashMatch = rot?.verifiedBootHash?.takeIf { it.isNotEmpty() && vbmeta != null }
                    ?.contentEquals(vbmeta)
                emit("round=${round + 1} chain=${chain.size} root=${chain.last().publicKey.algorithm} " +
                    "pkix=$path revoked=$revoked verifier=${verdict.javaClass.simpleName} softwareRootClaim=$claim " +
                    "extensions=$occurrences atLeaf=${parsed.first == leaf} fresh=$fresh newKey=$distinct keyMatch=$keyMatch " +
                    "challenge=$challengeMatch package=$packageMatch signer=$signerMatch " +
                    "level=${d.attestationSecurityLevel} boot=${rot?.verifiedBootState} locked=${rot?.deviceLocked} hashMatch=$bootHashMatch " +
                    "os=${d.osVersion} patch=${d.osPatchLevel} vendor=${d.vendorPatchLevel} bootPatch=${d.bootPatchLevel} cross=$cross")
            } finally {
                client.cleanup()
                assertTrue("Temporary alias was not removed", !keyStore.containsAlias(alias))
            }
        }
        val report = ScanOrchestrator(context).scan(ScanTier.L3)
        val row = report.collectorResults.single { it.collector == CollectorId.C13_ATTESTATION }
        emit("L3=${row.status} attest=${row.meta["attest"]} crl=${row.meta["crl"]} " +
            "chain=${row.meta["chain"]} confidence=${row.findings.map { it.confidence }} " +
            "findings=${row.findings.map { it.ruleId }} frameworks=${row.findings.mapNotNull { it.framework }}")
        if (expectSoftwareRoot || expectLegacyRsa) {
            assertTrue("Expected all three TEE samples and one StrongBox sample", challenges.size == 4)
        }
        if (expectLegacyRsa) {
            assertTrue(row.meta["attest"] == "trusted" && row.findings.isEmpty())
            val expectedStatus = when (row.meta["crl"]) {
                "live", "snapshot" -> CollectorResult.Status.OK
                "unavailable" -> CollectorResult.Status.DEGRADED
                else -> error("Missing revocation coverage")
            }
            assertTrue(row.status == expectedStatus)
        }
        if (expectSoftwareRoot) {
            assertTrue(row.status == CollectorResult.Status.DEGRADED && row.meta["chain"] == "rejected")
            assertTrue(row.meta["attest"] == "spoof_suspected" && row.meta["crl"] != null)
            val finding = row.findings.single()
            assertTrue(finding.ruleId == "attest.software_root_hardware_claim")
            assertTrue(finding.framework == null && finding.raw.isEmpty() && finding.confidence == Confidence.C)
            assertTrue(report.verdict.evidenceVector.count { it == finding.ruleId } == 1)
        }
        // FR-007: publish only completed test chains, in round order and leaf first.
        if (capture != null && certificates != null) {
            check(certificates.isNotEmpty() && capture.createNewFile()) { "No certificates or duplicate capture" }
            var complete = false
            try {
                capture.bufferedWriter(Charsets.US_ASCII).use { writer ->
                    for (cert in certificates) {
                        writer.write("-----BEGIN CERTIFICATE-----\n")
                        writer.write(android.util.Base64.encodeToString(cert.encoded, android.util.Base64.DEFAULT))
                        writer.write("-----END CERTIFICATE-----\n")
                    }
                }
                complete = true
            } finally {
                if (!complete) check(capture.delete()) { "Failed to remove incomplete capture" }
            }
        }
    }
}
