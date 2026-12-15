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
 * Google 官方 keybox 吊销状态消费（任务 5.2）：
 * 端点 https://android.googleapis.com/attestation/status（公开 JSON），
 * 按 Cache-Control max-age 节流拉取，离线快照兜底。
 *
 * 2026-12-14 审计修复：
 * 1. 吊销数据的来源随结果透传（[Source]）。此前拉取失败一律退化为空集，消费方无从区分
 *    「已核吊销、未命中」与「根本没能检查」——后者被当成前者（fail-open 且静默）。
 * 2. 拉取在后台线程进行，扫描路径上只做有界等待（[fetchWaitMs]）。此前同步拉取：补上 INTERNET
 *    权限后它才是真实网络调用，而端点不可达时连接会挂到 5s 超时——恰为 C13 的全部预算，
 *    那类网络下每次 L3 都会因吊销列表而超时降级。失败后退避（[failureBackoffMs]），
 *    避免不可达网络下每次扫描都空等。
 */
class CrlStore(
    /** fetcher: url -> (body, cacheControlMaxAgeSeconds?) */
    private val fetcher: (String) -> Pair<String, Long?> = { error("no fetcher wired") },
    private val snapshotStore: SnapshotStore = NoopSnapshotStore(),
    private val url: String = "https://android.googleapis.com/attestation/status",
    /** 快照最长可用年龄（按保存时刻计）；Google 端点 max-age=86400，留一周离线余量。 */
    private val maxSnapshotAgeMs: Long = DEFAULT_MAX_SNAPSHOT_AGE_MS,
    /** 扫描路径上等待在途拉取的上限：网络可达时通常一次等待内即得 LIVE，否则照常降级继续。 */
    private val fetchWaitMs: Long = DEFAULT_FETCH_WAIT_MS,
    /** 拉取失败后的退避窗口：期间不再发起。 */
    private val failureBackoffMs: Long = DEFAULT_FAILURE_BACKOFF_MS,
    private val fetchExecutor: ExecutorService = defaultFetchExecutor(),
) {
    interface SnapshotStore {
        /** 快照正文与保存时刻（未知传 null）；保存时刻参与陈旧判定。 */
        fun load(): Snapshot?
        fun save(body: String)

        data class Snapshot(val body: String, val savedAtMs: Long?)
    }

    class NoopSnapshotStore : SnapshotStore {
        override fun load(): SnapshotStore.Snapshot? = null
        override fun save(body: String) {}
    }

    /** 吊销数据来源——可信度 LIVE > SNAPSHOT ≫ UNAVAILABLE（未能检查）。 */
    enum class Source { LIVE, SNAPSHOT, UNAVAILABLE }

    data class Revocation(
        val revokedSerials: Set<String>,
        val source: Source,
        /** 非 LIVE 时的原因（供降级标注） */
        val reason: String? = null,
    )

    @Serializable
    data class StatusResponse(val entries: Map<String, StatusEntry> = emptyMap(), val validUntil: String? = null) {
        @Serializable
        data class StatusEntry(val status: String? = null, val reason: String? = null)
    }

    private val lock = Any()

    /** 最近一次在线成功的数据（null = 尚未成功过）。 */
    @Volatile
    private var cached: StatusResponse? = null

    /** [cached] 的拉取时刻。 */
    @Volatile
    private var lastFetchAtMs: Long = 0

    private var cachedMaxAgeSec: Long = DEFAULT_MAX_AGE_SEC

    /** 在途拉取（null = 无）。 */
    private var inflight: CompletableFuture<Void>? = null

    /** 最近一次失败：(该次拉取的起始时刻, 原因)。 */
    private var lastFailure: Pair<Long, String>? = null

    /** 当前吊销序列号集合（小写 hex）。force = 忽略节流与失败退避。 */
    fun revokedSerials(nowMs: Long = System.currentTimeMillis(), force: Boolean = false): Set<String> =
        revocation(nowMs, force).revokedSerials

    /**
     * 吊销集合 + 来源。节流窗口内有在线数据 → LIVE；否则按需发起后台拉取并至多等 [fetchWaitMs]：
     * 等到 → LIVE 并落快照；没等到/失败 → 快照兜底（过龄即弃）；都没有 → UNAVAILABLE + 空集，
     * 由消费方标注「吊销检查未执行」。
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
     * [cached] 是否仍在 max-age 内。年龄为负（系统时钟被回拨到拉取之前）时无从判断新鲜度——
     * 按过期处理、重新拉取，而不是让缓存一直「新鲜」（2026-12-15 审计返修）。
     */
    private fun isFreshLocked(nowMs: Long): Boolean {
        val ageMs = nowMs - lastFetchAtMs
        return cached != null && ageMs >= 0 && ageMs < cachedMaxAgeSec * 1000
    }

    /** 发起后台拉取；状态落盘由后台任务完成，调用方只负责有界等待。 */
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
            // 仍在后台进行：调用方照常降级继续，结果就绪后下次调用即得 LIVE
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // 后台任务自身不抛（内部 runCatching）；此处仅为完备性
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
            // 「保存于未来」= 时钟被回拨：无法确认仍在保质期内 → 不采用，降级可见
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
