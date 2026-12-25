package com.detectany.data.signature

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.math.ec.rfc8032.Ed25519
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/** The signature covers the canonical JSON bytes of the payload. */
@Serializable
data class SignedUpdate(
    val version: Long,
    /** Base version for a delta. Null represents a complete replacement. */
    val baseVersion: Long? = null,
    val payload: SignatureDb,
    /** Base64-encoded Ed25519 signature over the payload. */
    val signatureBase64: String,
)

object UpdateCodec {
    val json: Json get() = BundledSignatureDb.json

    /** Canonical bytes shared by the signer and verifier. */
    fun payloadBytes(payload: SignatureDb): ByteArray =
        BundledSignatureDb.json.encodeToString(SignatureDb.serializer(), payload).toByteArray(Charsets.UTF_8)
}

/**
 * Verify Ed25519 signatures with the lightweight implementation available on Android. See
 * SignatureVerifierDeviceTest.
 */
@OptIn(ExperimentalEncodingApi::class)
class SignatureVerifier(publicKeyX509Base64: String) {

    /** Extract the 32-byte public key from SubjectPublicKeyInfo. */
    private val publicKey: ByteArray = decodePublicKey(publicKeyX509Base64)

    /** Verify the signature over canonical payload bytes. */
    fun verify(update: SignedUpdate): Boolean =
        verify(UpdateCodec.payloadBytes(update.payload), update.signatureBase64)

    /** Return false for invalid messages or malformed Base64 signatures. */
    fun verify(message: ByteArray, signatureBase64: String): Boolean = runCatching {
        val signature = Base64.Default.decode(signatureBase64)
        signature.size == SIGNATURE_BYTES && Ed25519.verify(signature, 0, publicKey, 0, message, 0, message.size)
    }.getOrDefault(false)

    companion object {
        private const val KEY_BYTES = 32
        private const val SIGNATURE_BYTES = 64

        /** RFC 8410 encodes the 32-byte key in a bit string. */
        private val ED25519_SPKI_PREFIX =
            byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

        /** Parse the complete X.509 key encoding and reject malformed input. */
        internal fun decodePublicKey(publicKeyX509Base64: String): ByteArray {
            val der = Base64.Default.decode(publicKeyX509Base64)
            require(
                der.size == ED25519_SPKI_PREFIX.size + KEY_BYTES &&
                    der.copyOfRange(0, ED25519_SPKI_PREFIX.size).contentEquals(ED25519_SPKI_PREFIX),
            ) { "not an Ed25519 SubjectPublicKeyInfo (${der.size} bytes)" }
            return der.copyOfRange(ED25519_SPKI_PREFIX.size, der.size)
        }
    }
}

/** Outcome of applying an update. */
sealed interface ApplyResult {
    data class Applied(val db: SignatureDb) : ApplyResult

    /**
     * The rejection kind determines whether the stored chain can be modified.
     */
    data class Rejected(val reason: String, val kept: SignatureDb, val kind: Rejection = Rejection.CONTENT) : ApplyResult
}

enum class Rejection {
    /** An invalid envelope invalidates every dependent delta. */
    CONTENT,

    /** Skip covered versions after a bundled database upgrade and continue replay. */
    ALREADY_INCLUDED,

    /** When verification is unavailable, preserve the stored chain intact. */
    CHANNEL_UNAVAILABLE,
}

/**
 * Validate before replacing the current database. A rejected update must leave the current version
 * intact.
 */
class SignatureStore(
    initial: SignatureDb = BundledSignatureDb.db,
    /** Null indicates that the channel is unavailable. */
    private val verifier: SignatureVerifier? = null,
    private val maxDeltaBytes: Int = 200 * 1024,
    /**
     * Report invalid key configuration separately from a missing key.
     */
    private val channelUnavailableReason: String? = null,
) {
    @Volatile
    private var currentDb: SignatureDb = initial

    fun current(): SignatureDb = currentDb

    /**
     * Check and advance the version under one lock to prevent concurrent rollback.
     */
    @Synchronized
    fun apply(update: SignedUpdate): ApplyResult {
        val bytes = UpdateCodec.payloadBytes(update.payload)
        if (bytes.size > maxDeltaBytes) {
            return ApplyResult.Rejected("payload ${bytes.size}B exceeds cap $maxDeltaBytes", currentDb)
        }
        if (verifier == null) {
            return ApplyResult.Rejected(
                channelUnavailableReason ?: "update channel not configured (bundled only)",
                currentDb,
                Rejection.CHANNEL_UNAVAILABLE,
            )
        }
        if (!verifier.verify(update)) {
            return ApplyResult.Rejected("bad ed25519 signature", currentDb)
        }
        // Only the payload is signed. Require its version to match the outer envelope version before
        // advancing the store.
        if (update.version != update.payload.version) {
            return ApplyResult.Rejected(
                "envelope version ${update.version} not covered by signature (payload.version=${update.payload.version})",
                currentDb,
            )
        }
        if (update.version <= currentDb.version) {
            return ApplyResult.Rejected(
                "version regression: ${update.version} <= ${currentDb.version}",
                currentDb,
                Rejection.ALREADY_INCLUDED,
            )
        }
        update.payload.validationError(partial = update.baseVersion != null)?.let { return ApplyResult.Rejected(it, currentDb) }
        val merged: SignatureDb = if (update.baseVersion == null) {
            update.payload.copy(version = update.version)
        } else {
            if (update.baseVersion != currentDb.version) {
                return ApplyResult.Rejected("delta base mismatch: expected ${currentDb.version}, got ${update.baseVersion}", currentDb)
            }
            merge(currentDb, update.payload, update.version)
        }
        merged.validationError()?.let { return ApplyResult.Rejected(it, currentDb) }
        currentDb = merged
        return ApplyResult.Applied(merged)
    }

    /** Merge entries by stable identifier and replace baselines by key. */
    internal fun merge(base: SignatureDb, delta: SignatureDb, newVersion: Long): SignatureDb = SignatureDb(
        version = newVersion,
        paths = mergeById(base.paths, delta.paths) { it.id },
        apps = mergeById(base.apps, delta.apps) { it.id },
        sockets = mergeById(base.sockets, delta.sockets) { it.id },
        properties = mergeById(base.properties, delta.properties) { it.id },
        // Preserve filesystem entries when applying partial updates.
        filesystems = mergeById(base.filesystems, delta.filesystems) { it.id },
        systemCas = mergeById(base.systemCas, delta.systemCas) { it.framework },
        overlaySources = base.overlaySources + delta.overlaySources,
        mountPair = delta.mountPair ?: base.mountPair,
        mountPairAlternates = delta.mountPairAlternates.takeIf { it.items != null } ?: base.mountPairAlternates,
        mountChecks = delta.mountChecks ?: base.mountChecks,
        supercalls = base.supercalls + delta.supercalls.filter { d -> base.supercalls.none { it.family == d.family } },
        keyboxBlacklist = base.keyboxBlacklist + delta.keyboxBlacklist.filterNot { d -> base.keyboxBlacklist.any { it.serialHex == d.serialHex } },
        deviceBaselines = base.deviceBaselines + delta.deviceBaselines.filterNot { d -> base.deviceBaselines.any { it.model == d.model } },
    )

    private fun <T> mergeById(base: List<T>, delta: List<T>, id: (T) -> String): List<T> {
        val byId = base.associateBy(id).toMutableMap()
        delta.forEach { byId[id(it)] = it }
        return byId.values.toList()
    }
}
