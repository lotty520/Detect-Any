package com.detectany.data.signature

import com.detectany.compat.platform.net.SecureChannel
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URL

/**
 * Fetch signed envelopes in version order. Verify every envelope separately.
 */
object OnlineChannel {

    private const val CONNECT_TIMEOUT_MS = 5_000L
    private const val READ_TIMEOUT_MS = 10_000L
    const val MAX_ENVELOPE_BYTES: Int = 200 * 1024

    /** Bound the update index size. */
    const val MAX_INDEX_BYTES: Int = 64 * 1024

    /**
     * Limit catch-up work per refresh on devices far behind.
     */
    const val MAX_ENVELOPES_PER_REFRESH: Int = 32

    /** Accept a single envelope or a version index. */
    sealed interface Document {
        data class Envelope(val json: String) : Document
        data class Index(val entries: List<IndexEntry>) : Document
    }

    /** Each index entry points to one independently verified envelope. */
    @Serializable
    data class IndexEntry(val version: Long, val url: String)

    /** Return the fetched prefix and indicate where retrieval stopped. */
    data class ChainFetch(val envelopes: List<String>, val failure: String? = null)

    /**
     * Use platform trust for the default transport.
     */
    private val transport: SecureChannel by lazy {
        SecureChannel.platformPinned(pins = emptyMap(), connectTimeoutMs = CONNECT_TIMEOUT_MS, readTimeoutMs = READ_TIMEOUT_MS)
    }

    /** Allow extra index metadata without relaxing envelope verification. */
    private val indexJson = Json { ignoreUnknownKeys = true }

    /** Reject unsuccessful or oversized envelope responses. */
    fun fetchUpdate(url: String, channel: SecureChannel = transport): String =
        channel.getText(URL(url), accept = "application/json", maxBodyBytes = MAX_ENVELOPE_BYTES).text

    /** Bound reads for both index and envelope documents. */
    fun fetchText(url: String, maxBodyBytes: Int = MAX_ENVELOPE_BYTES): String =
        transport.getText(URL(url), accept = "application/json", maxBodyBytes = maxBodyBytes).text

    /** Require either an envelope object or an index array. */
    fun parseDocument(text: String): Document = when (text.trimStart().firstOrNull()) {
        '{' -> Document.Envelope(text)
        '[' -> Document.Index(indexJson.decodeFromString(ListSerializer(IndexEntry.serializer()), text))
        else -> throw IllegalArgumentException("update document is neither an envelope nor an index")
    }

    /**
     * Select newer same-origin URLs in ascending version order. Remove duplicates and cap the batch.
     * A missing prerequisite causes the dependent delta to fail baseline validation.
     */
    fun planFrom(index: Document.Index, currentVersion: Long, indexUrl: URI): List<URI> =
        index.entries.asSequence()
            .mapNotNull { entry ->
                val uri = runCatching { URI(entry.url.trim()) }.getOrNull() ?: return@mapNotNull null
                if (uri.userInfo != null || !sameOrigin(indexUrl, uri)) null else entry.version to uri
            }
            .filter { it.first > currentVersion }
            .sortedBy { it.first }
            .distinctBy { it.first }
            .take(MAX_ENVELOPES_PER_REFRESH)
            .map { it.second }
            .toList()

    /**
     * Stop at the first failed fetch. Tests inject the transport.
     */
    fun fetchChain(
        index: Document.Index,
        currentVersion: Long,
        indexUrl: URI,
        fetch: (URI, Int) -> String = { uri, maxBytes -> fetchText(uri.toString(), maxBytes) },
    ): ChainFetch {
        val texts = mutableListOf<String>()
        for (uri in planFrom(index, currentVersion, indexUrl)) {
            val text = runCatching { fetch(uri, MAX_ENVELOPE_BYTES) }
                .getOrElse { return ChainFetch(texts.toList(), "${uri.path}: ${it.javaClass.simpleName}") }
            texts += text
        }
        return ChainFetch(texts.toList())
    }

    /** Compare scheme, host and effective port. */
    fun sameOrigin(a: URI, b: URI): Boolean =
        a.scheme.equals(b.scheme, ignoreCase = true) &&
            a.host.equals(b.host, ignoreCase = true) &&
            effectivePort(a) == effectivePort(b)

    private fun effectivePort(uri: URI): Int =
        if (uri.port != -1) uri.port else when (uri.scheme?.lowercase()) {
            "https" -> 443
            "http" -> 80
            else -> -1
        }
}
