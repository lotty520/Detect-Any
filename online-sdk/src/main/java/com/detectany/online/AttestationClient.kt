package com.detectany.online

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.os.Build
import com.detectany.core.nativeplatform.PropJni
import java.nio.ByteBuffer
import java.text.SimpleDateFormat
import java.util.Locale
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Request key attestation with a fresh challenge on supported devices.
 */
internal interface AttestationSource : java.io.Closeable {
    data class Result(val challenge: ByteArray, val chain: List<X509Certificate>)
    fun attest(): Result?
    override fun close()
}

/** Failure must reach the proof window before the chain can be encoded. */
internal fun removeTemporaryKey(alias: String, delete: (String) -> Unit, contains: (String) -> Boolean) {
    delete(alias)
    check(!contains(alias)) { "Temporary key cleanup failed" }
}

internal class AttestationClient(
    private val challenge: ByteArray,
    private val alias: String = "detectany_attest_${System.nanoTime()}",
) : AttestationSource {

    /** Return null when the device cannot supply an attestation. */
    override fun attest(): AttestationSource.Result? = run {
        require(challenge.size == 32)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .build()
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        kpg.initialize(spec)
        kpg.generateKeyPair()

        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val chain = ks.getCertificateChain(alias)?.toList()?.filterIsInstance<X509Certificate>() ?: return null
        if (chain.isEmpty()) return null
        AttestationSource.Result(challenge, chain)
    }

    override fun close() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        removeTemporaryKey(alias, ks::deleteEntry, ks::containsAlias)
    }
}

internal object HardwareProof {
    private fun property(key: String): String? = try {
        PropJni.propGet(key)
    } catch (_: LinkageError) { null } catch (_: SecurityException) { null }

    // L3 only. The server interprets these declarations after admission.
    internal fun declarations(lock: String?, patch: String?, first: String?): ByteArray {
        val locked = when (lock) { "0" -> 1; "1" -> 2; else -> 0 }
        val month = patch?.takeIf { it.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")) }?.let {
            val parser = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }
            if (parser.parse(it, java.text.ParsePosition(0)) == null) null
            else it.take(7).replace("-", "").toInt().takeIf { n -> n >= 100001 }
        } ?: 0
        val launch = when (first?.toIntOrNull()) {
            in 1..25 -> 1
            in 26..35 -> 2
            in 36..Int.MAX_VALUE -> 3
            else -> 0
        }
        return ByteBuffer.allocate(6).put(locked.toByte()).putInt(month).put(launch.toByte()).array()
    }

    fun currentDeclarations() = declarations(property("ro.boot.flash.locked"), Build.VERSION.SECURITY_PATCH,
        property("ro.product.first_api_level"))
}
