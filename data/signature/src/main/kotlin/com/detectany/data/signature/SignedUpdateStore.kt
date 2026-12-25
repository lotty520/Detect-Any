package com.detectany.data.signature

import kotlinx.serialization.builtins.ListSerializer
import java.io.File

/**
 * Persist the ordered envelope chain and verify it against the bundled baseline at each startup.
 */
class SignedUpdateStore(
    private val file: File,
    /** Mirror the per-envelope limit in the verifier. */
    private val maxEnvelopeBytes: Int = OnlineChannel.MAX_ENVELOPE_BYTES,
    /** Bound the full chain before allocating memory. */
    private val maxFileBytes: Int = DEFAULT_MAX_FILE_BYTES,
) {

    sealed interface Loaded {
        /** The valid prefix was loaded. The note describes any discarded suffix. */
        data class Applied(val version: Long, val note: String? = null) : Loaded

        /**
         * The file was present but no updates were applied. Preserve it when verification is
         * unavailable.
         */
        data class Ignored(val reason: String) : Loaded

        /** No persisted envelopes. */
        object Absent : Loaded
    }

    /** Replay envelopes in order, reporting failures without throwing into startup. */
    fun load(store: SignatureStore): Loaded {
        val chain = when (val read = readChain()) {
            ReadResult.Missing -> return Loaded.Absent
            is ReadResult.Corrupt -> {
                clear()
                return Loaded.Ignored(read.detail)
            }
            is ReadResult.Chain -> read.envelopes
        }
        if (chain.isEmpty()) {
            clear()
            return Loaded.Absent
        }

        val replay = replay(store, chain)
        if (replay.channelUnavailableReason != null) return Loaded.Ignored(replay.channelUnavailableReason)

        // Rewrite only the surviving prefix after a partial replay.
        if (replay.survived.size != chain.size) {
            if (replay.survived.isEmpty()) clear() else runCatching { writeChain(replay.survived) }
        }
        val lastApplied = replay.lastAppliedVersion
        return if (lastApplied != null) {
            Loaded.Applied(lastApplied, replay.breakReason)
        } else {
            Loaded.Ignored(replay.breakReason ?: "already included in the bundled baseline")
        }
    }

    private data class Replay(
        /** Accepted envelopes in original order. */
        val survived: List<SignedUpdate>,
        val lastAppliedVersion: Long?,
        /** First invalid envelope, if any. */
        val breakReason: String?,
        /** A disabled channel leaves the file untouched. */
        val channelUnavailableReason: String? = null,
    )

    private fun replay(store: SignatureStore, chain: List<SignedUpdate>): Replay {
        val survived = ArrayList<SignedUpdate>(chain.size)
        var lastApplied: Long? = null
        for (envelope in chain) {
            val outcome = runCatching { store.apply(envelope) }.getOrElse {
                ApplyResult.Rejected("malformed envelope: ${it.message ?: it.javaClass.simpleName}", store.current())
            }
            when (outcome) {
                is ApplyResult.Applied -> {
                    survived += envelope
                    lastApplied = outcome.db.version
                }
                is ApplyResult.Rejected -> when (outcome.kind) {
                    // Skip versions covered by a newer bundled database.
                    Rejection.ALREADY_INCLUDED -> Unit
                    Rejection.CHANNEL_UNAVAILABLE -> return Replay(survived, lastApplied, null, outcome.reason)
                    // Later deltas depend on the rejected predecessor.
                    Rejection.CONTENT -> return Replay(survived, lastApplied, "chain truncated at v${envelope.version}: ${outcome.reason}")
                }
            }
        }
        return Replay(survived, lastApplied, null)
    }

    /**
     * Append an accepted envelope atomically. Do not persist malformed or oversized inputs.
     */
    @Synchronized
    fun save(jsonText: String) {
        runCatching {
            if (jsonText.toByteArray(Charsets.UTF_8).size > maxEnvelopeBytes) return@runCatching
            val envelope = runCatching { decodeEnvelope(jsonText) }.getOrNull() ?: return@runCatching
            val persisted = (readChain() as? ReadResult.Chain)?.envelopes.orEmpty()
            writeChain(compact(persisted + envelope))
        }
    }

    fun clear() {
        runCatching { file.delete() }
    }

    /** Retain only the suffix starting at the last full replacement. */
    internal fun compact(chain: List<SignedUpdate>): List<SignedUpdate> {
        val lastFull = chain.indexOfLast { it.baseVersion == null }
        return if (lastFull <= 0) chain else chain.subList(lastFull, chain.size)
    }

    private sealed interface ReadResult {
        object Missing : ReadResult
        data class Corrupt(val detail: String) : ReadResult
        data class Chain(val envelopes: List<SignedUpdate>) : ReadResult
    }

    private fun readChain(): ReadResult = runCatching {
        if (!file.isFile) return ReadResult.Missing
        val length = file.length()
        if (length <= 0) return ReadResult.Missing
        if (length > maxFileBytes) return ReadResult.Corrupt("persisted signature updates exceed $maxFileBytes bytes")
        val text = file.readText(Charsets.UTF_8)
        if (text.isBlank()) return ReadResult.Missing
        ReadResult.Chain(decodeChain(text))
    }.getOrElse { ReadResult.Corrupt("malformed envelope store: ${it.message?.take(80) ?: it.javaClass.simpleName}") }

    private fun writeChain(chain: List<SignedUpdate>) {
        val bytes = encodeChain(chain).toByteArray(Charsets.UTF_8)
        // A chain that cannot be read at startup must never replace the last valid file.
        if (bytes.size > maxFileBytes) return
        val dir = file.absoluteFile.parentFile
        if (dir != null && !dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return
        val tmp = File(dir, file.name + ".tmp")
        try {
            tmp.writeBytes(bytes)
            if (!tmp.renameTo(file)) tmp.delete()
        } catch (e: java.io.IOException) {
            tmp.delete()
        }
    }

    private val chainSerializer = ListSerializer(SignedUpdate.serializer())

    private fun decodeChain(text: String): List<SignedUpdate> = UpdateCodec.json.decodeFromString(chainSerializer, text)

    private fun decodeEnvelope(text: String): SignedUpdate = UpdateCodec.json.decodeFromString(SignedUpdate.serializer(), text)

    private fun encodeChain(chain: List<SignedUpdate>): String = UpdateCodec.json.encodeToString(chainSerializer, chain)

    companion object {
        const val DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024
    }
}
