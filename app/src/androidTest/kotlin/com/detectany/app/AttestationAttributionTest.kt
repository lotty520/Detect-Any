package com.detectany.app

import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.feature.attestation.AttestationVerifier
import com.detectany.selfguard.SelfGuardService
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.FileInputStream
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/** Test-only timing windows for an external, read-only Binder observer. */
class AttestationAttributionTest {
    private fun emit(value: String) {
        InstrumentationRegistry.getInstrumentation().sendStatus(2, Bundle().apply {
            putString("tsStep", value)
        })
    }

    private fun canOpen(path: String): Boolean = try {
        FileInputStream(path).use { true }
    } catch (_: IOException) {
        false
    } catch (_: SecurityException) {
        false
    }

    private fun <T> window(name: String, block: () -> T): T {
        emit("begin $name ${SystemClock.elapsedRealtime()}")
        SystemClock.sleep(600)
        val start = SystemClock.elapsedRealtime()
        val value = block()
        val end = SystemClock.elapsedRealtime()
        SystemClock.sleep(550)
        emit("end $name $start $end")
        SystemClock.sleep(150)
        return value
    }

    private fun generate(alias: String, challenge: ByteArray?) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (challenge != null) setAttestationChallenge(challenge) }
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(spec)
            generateKeyPair()
        }
    }

    @Test fun compareOperations() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("attestationAttribution") == "1")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val logDir = "/dev/binderfs/binder_logs"
        emit("access stats=${canOpen("$logDir/stats")} history=${canOpen("$logDir/transaction_log")} " +
            "self=${canOpen("$logDir/proc/${Process.myPid()}")}")
        val factory = CertificateFactory.getInstance("X.509")
        val roots = listOf("attestation_root_rsa.pem", "attestation_root_ecdsa.pem").flatMap { asset ->
            context.assets.open(asset).use { factory.generateCertificates(it).filterIsInstance<X509Certificate>() }
        }
        check(roots.isNotEmpty())
        val verifier = AttestationVerifier(roots)
        val signer = SelfGuardService.computeSignatureDigest(context)
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val ordinary = "detectany_control_${UUID.randomUUID()}"
        val attested = "detectany_review_${UUID.randomUUID()}"
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        check(!store.containsAlias(ordinary) && !store.containsAlias(attested))
        fun read(alias: String) = checkNotNull(store.getCertificateChain(alias)).filterIsInstance<X509Certificate>()
        try {
            window("quiet") { SystemClock.sleep(50) }
            window("ordinaryGenerate") { generate(ordinary, null) }
            window("attestedGenerate") { generate(attested, challenge) }
            val control = window("ordinaryRead") { read(ordinary) }
            val chain = window("attestedRead") { read(attested) }
            val repeated = window("threeReads") { List(3) { read(attested) } }
            window("quietAfter") { SystemClock.sleep(50) }
            assertTrue("Repeated retrieval changed the chain", repeated.all { it == chain })
            val verdict = verifier.verify(chain, challenge, context.packageName, expectedSignerDigest = signer)
            val claim = (verdict as? AttestationVerifier.Verdict.Rejected)?.softwareRootClaim
            emit("result ordinary=${control.size} attested=${chain.size} stable=true " +
                "verdict=${verdict.javaClass.simpleName} softwareClaim=$claim")
        } finally {
            try {
                store.deleteEntry(attested)
            } finally {
                store.deleteEntry(ordinary)
            }
            assertTrue("Temporary alias remains", !store.containsAlias(ordinary) && !store.containsAlias(attested))
            emit("cleanup complete")
        }
    }
}
