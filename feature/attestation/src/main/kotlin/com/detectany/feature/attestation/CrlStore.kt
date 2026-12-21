package com.detectany.feature.attestation

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Cache https://android.googleapis.com/attestation/status responses and share a bounded background
 * fetch so offline scans do not repeatedly block.
 */
class CrlStore(
    /** fetcher: url -> (body, cacheControlMaxAgeSeconds?) */
    private val fetcher: (String) -> Pair<String, Long?> = { error("no fetcher wired") },
    private val snapshotStore: SnapshotStore = NoopSnapshotStore(),
    private val url: String = "https://android.googleapis.com/attestation/status",
    /** Limit the age of a persisted snapshot using its save time. */
    private val maxSnapshotAgeMs: Long = DEFAULT_MAX_SNAPSHOT_AGE_MS,
    /** Bound the caller wait independently of the network deadline. */
    private val fetchWaitMs: Long = DEFAULT_FETCH_WAIT_MS,
    /** Back off after a failed request. */
    private val failureBackoffMs: Long = DEFAULT_FAILURE_BACKOFF_MS,
    private val fetchExecutor: ExecutorService = defaultFetchExecutor(),
) {
    interface SnapshotStore {
        /** Retain the original save time for freshness checks. */
        fun load(): Snapshot?
        fun save(body: String)

        data class Snapshot(val body: String, val savedAtMs: Long?)
    }

    class NoopSnapshotStore : SnapshotStore {
        override fun load(): SnapshotStore.Snapshot? = null
        override fun save(body: String) {}
    }

    /** Distinguish live data, an offline snapshot and unavailable revocation checks. */
    enum class Source { LIVE, SNAPSHOT, UNAVAILABLE }

    data class Revocation(
        val revokedSerials: Set<String>,
        val source: Source,
        /** Explain why a live result was unavailable. */
        val reason: String? = null,
    )

    @Serializable
    data class StatusResponse(val entries: Map<String, StatusEntry> = emptyMap(), val validUntil: String? = null) {
        @Serializable
        data class StatusEntry(val status: String? = null, val reason: String? = null)
    }

    private val lock = Any()

    /** Last successful network response. */
    @Volatile
    private var cached: StatusResponse? = null

    /** Time of the successful fetch. */
    @Volatile
    private var lastFetchAtMs: Long = 0

    private var cachedMaxAgeSec: Long = DEFAULT_MAX_AGE_SEC

    /** One shared in-flight request. */
    private var inflight: CompletableFuture<Void>? = null

    /** Record the failed request time and reason. */
    private var lastFailure: Pair<Long, String>? = null

    /** Return lowercase hexadecimal serial numbers and support a forced refresh. */
    fun revokedSerials(nowMs: Long = System.currentTimeMillis(), force: Boolean = false): Set<String> =
        revocation(nowMs, force).revokedSerials

    /**
     * Return the serials and their source. Explicitly label unavailable checks.
     */
    fun revocation(nowMs: Long = System.currentTimeMillis(), force: Boolean = false): Revocation {
        val pending = synchronized(lock) {
            if (!force && isFreshLocked(nowMs)) return Revocation(cached!!.revoked(), Source.LIVE)
            val backingOff = !force && lastFailure != null && nowMs - lastFailure!!.first < failureBackoffMs
            if (!backingOff) startFetchLocked(nowMs)
            inflight
        }
        pending?.let { awaitBounded(it) }
        return live(nowMs) ?: fromSnapshot(nowMs, notLiveReason())
    }

    /**
     * A clock rollback must not extend cache freshness.
     */
    private fun isFreshLocked(nowMs: Long): Boolean {
        val ageMs = nowMs - lastFetchAtMs
        return cached != null && ageMs >= 0 && ageMs < cachedMaxAgeSec * 1000
    }

    /** The background task owns persistence. Callers wait only for their budget. */
    private fun startFetchLocked(nowMs: Long) {
        if (inflight != null) return
        inflight = try {
            CompletableFuture.runAsync({
                val outcome = runCatching { fetcher(url) }
                synchronized(lock) {
                    inflight = null
                    if (outcome.isSuccess) {
                        val (body, maxAge) = outcome.getOrThrow()
                        val parsed = runCatching { parse(body) }
                        if (parsed.isSuccess) {
                            maxAge?.let { cachedMaxAgeSec = it }
                            cached = parsed.getOrThrow()
                            lastFetchAtMs = nowMs
                            lastFailure = null
                            runCatching { snapshotStore.save(body) }
                        } else {
                            lastFailure = nowMs to "malformed response (${parsed.exceptionOrNull()?.javaClass?.simpleName})"
                        }
                    } else {
                        val e = outcome.exceptionOrNull()
                        lastFailure = nowMs to "fetch failed (${e?.javaClass?.simpleName}: ${e?.message?.take(80)})"
                    }
                }
            }, fetchExecutor)
        } catch (e: RejectedExecutionException) {
            lastFailure = nowMs to "fetch rejected (${e.message ?: "executor shut down"})"
            null
        }
    }

    private fun awaitBounded(pending: CompletableFuture<Void>) {
        try {
            pending.get(fetchWaitMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            // Allow the fetch to finish for the next scan after a caller times out.
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // Handle background failures within the task.
        }
    }

    private fun live(nowMs: Long): Revocation? = synchronized(lock) {
        if (isFreshLocked(nowMs)) Revocation(cached!!.revoked(), Source.LIVE) else null
    }

    private fun notLiveReason(): String = synchronized(lock) {
        when {
            inflight != null -> "fetch still in progress after ${fetchWaitMs}ms"
            lastFailure != null -> lastFailure!!.second
            else -> "no fetch result"
        }
    }

    private fun fromSnapshot(nowMs: Long, failure: String): Revocation {
        val snap = runCatching { snapshotStore.load() }.getOrNull()
            ?: return Revocation(emptySet(), Source.UNAVAILABLE, failure?.let { "$it; no snapshot" } ?: "no snapshot")
        val ageMs = snap.savedAtMs?.let { nowMs - it }
        if (ageMs != null && ageMs < 0) {
            // A future save time indicates a clock rollback. Avoid using an unverifiable snapshot.
            return Revocation(emptySet(), Source.UNAVAILABLE, "snapshot age unknown (clock set back since it was saved)")
        }
        if (ageMs != null && ageMs > maxSnapshotAgeMs) {
            return Revocation(emptySet(), Source.UNAVAILABLE, "snapshot expired (${ageMs / DAY_MS} days old)")
        }
        val parsed = runCatching { parse(snap.body) }.getOrNull()
            ?: return Revocation(emptySet(), Source.UNAVAILABLE, "snapshot unreadable")
        return Revocation(parsed.revoked(), Source.SNAPSHOT, failure?.let { "$it; using snapshot" } ?: "using snapshot")
    }

    fun current(): StatusResponse =
        cached ?: (snapshotStore.load()?.let { runCatching { parse(it.body) }.getOrNull() } ?: StatusResponse())

    private fun StatusResponse.revoked(): Set<String> = entries.filter { it.value.status == "REVOKED" }.keys

    internal fun parse(body: String): StatusResponse =
        Json { ignoreUnknownKeys = true }.decodeFromString(StatusResponse.serializer(), body)

    companion object {
        const val DAY_MS = 86_400_000L
        const val DEFAULT_MAX_AGE_SEC = 3600L
        const val DEFAULT_MAX_SNAPSHOT_AGE_MS = 7L * DAY_MS
        const val DEFAULT_FETCH_WAIT_MS = 1_000L
        const val DEFAULT_FAILURE_BACKOFF_MS = 10 * 60_000L

        private fun defaultFetchExecutor(): ExecutorService =
            Executors.newSingleThreadExecutor { r ->
                Thread(r, "DetectAny-Crl").apply { isDaemon = true }
            }
    }
}
