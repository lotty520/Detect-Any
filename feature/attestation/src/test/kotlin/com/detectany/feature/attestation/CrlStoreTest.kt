package com.detectany.feature.attestation

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** 任务 5.2：CRL 解析/节流/离线快照。 */
class CrlStoreTest {

    private val body = """
        {"entries": {"aabbcc": {"status": "REVOKED", "reason": "KEY_COMPROMISE"}, "112233": {"status": "SUSPENDED"}}, "validUntil": "2026-12-01"}
    """.trimIndent()

    /** 内存快照桩：记录正文与保存时刻（模拟磁盘文件的 mtime）。 */
    private class MemSnapshot : CrlStore.SnapshotStore {
        var saved: CrlStore.SnapshotStore.Snapshot? = null
        override fun load(): CrlStore.SnapshotStore.Snapshot? = saved
        override fun save(b: String) {
            saved = CrlStore.SnapshotStore.Snapshot(b, 1_000L)
        }
    }

    @Test
    fun parsesAndFiltersRevoked() {
        var fetched = 0
        val store = CrlStore(fetcher = { fetched++; body to 60L })
        val revoked = store.revokedSerials(nowMs = 1000L)
        assertEquals(setOf("aabbcc"), revoked)
        assertEquals(1, fetched)
        // 节流：窗口内第二次调用不再拉取
        store.revokedSerials(nowMs = 2000L)
        assertEquals(1, fetched)
        // force 越过节流
        store.revokedSerials(nowMs = 2000L, force = true)
        assertEquals(2, fetched)
    }

    @Test
    fun offlineFallsBackToSnapshot() {
        var online = true
        val snap = MemSnapshot()
        val store = CrlStore(fetcher = { if (online) body to 60L else error("offline") }, snapshotStore = snap)
        // 第一次在线：成功并保存快照
        assertEquals(setOf("aabbcc"), store.revokedSerials(nowMs = 1000L))
        assertTrue(snap.saved != null)
        // 窗口过期后离线（快照 2 天龄，在 7 天上限内）：快照兜底
        online = false
        assertEquals(setOf("aabbcc"), store.revokedSerials(nowMs = 2 * CrlStore.DAY_MS))
    }

    // ---- 2026-12-14 审计修复：来源透传（「已核未命中」≠「没能检查」） ----

    @Test
    fun liveFetchReportsLiveSource() {
        val store = CrlStore(fetcher = { body to 60L })
        val r = store.revocation(nowMs = 1000L)
        assertEquals(CrlStore.Source.LIVE, r.source)
        assertEquals(setOf("aabbcc"), r.revokedSerials)
        assertNull(r.reason)
        // 节流窗口内再次读取仍报告 LIVE
        assertEquals(CrlStore.Source.LIVE, store.revocation(nowMs = 2000L).source)
    }

    @Test
    fun offlineWithoutSnapshotIsUnavailableNotEmptyClean() {
        var fetches = 0
        val store = CrlStore(fetcher = { fetches++; error("EACCES") })
        val r = store.revocation(nowMs = 1000L)
        assertEquals(CrlStore.Source.UNAVAILABLE, r.source)
        assertTrue(r.revokedSerials.isEmpty())
        assertTrue(r.reason.orEmpty().contains("no snapshot"), r.reason)
        // 失败后退避：窗口内不再发起（不可达网络下不至于每次扫描都空等）
        store.revocation(nowMs = 2000L)
        assertEquals(1, fetches)
        // 退避窗口过后重试
        store.revocation(nowMs = 1000L + CrlStore.DEFAULT_FAILURE_BACKOFF_MS + 1)
        assertEquals(2, fetches)
        // force 越过退避
        store.revocation(nowMs = 3000L, force = true)
        assertEquals(3, fetches)
    }

    @Test
    fun slowFetchNeverBlocksTheScanPath() {
        // 端点不可达（连接挂起）：调用方至多等 fetchWaitMs，绝不被网络拖住——
        // C13 只有 5s 预算，同步拉取会让这类网络下的每次 L3 都超时降级
        val release = java.util.concurrent.atomic.AtomicBoolean(false)
        val store = CrlStore(
            fetcher = {
                while (!release.get()) {
                    try {
                        Thread.sleep(20)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
                body to 60L
            },
            fetchWaitMs = 150L,
        )
        try {
            val started = System.nanoTime()
            val r = store.revocation(nowMs = System.currentTimeMillis())
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(elapsedMs < 900, "调用方不得被网络拖住，实测 ${elapsedMs}ms")
            assertEquals(CrlStore.Source.UNAVAILABLE, r.source)
            assertTrue(r.reason.orEmpty().contains("still in progress"), r.reason)
        } finally {
            release.set(true)
        }
        // 后台拉取完成后，下一次调用即得 LIVE（无需再等网络）
        val live = waitForLive(store)
        assertEquals(CrlStore.Source.LIVE, live.source)
        assertEquals(setOf("aabbcc"), live.revokedSerials)
    }

    private fun waitForLive(store: CrlStore): CrlStore.Revocation {
        val deadline = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < deadline) {
            val r = store.revocation(nowMs = System.currentTimeMillis())
            if (r.source == CrlStore.Source.LIVE) return r
            Thread.sleep(20)
        }
        return store.revocation(nowMs = System.currentTimeMillis()).also { error("后台拉取未在 5s 内完成: $it") }
    }

    @Test
    fun offlineWithSnapshotReportsSnapshotAndReason() {
        var online = true
        val snap = MemSnapshot()
        val store = CrlStore(fetcher = { if (online) body to 60L else error("offline") }, snapshotStore = snap)
        assertEquals(CrlStore.Source.LIVE, store.revocation(nowMs = 1000L).source)
        online = false
        val r = store.revocation(nowMs = 2 * CrlStore.DAY_MS)
        assertEquals(CrlStore.Source.SNAPSHOT, r.source)
        assertEquals(setOf("aabbcc"), r.revokedSerials)
        assertTrue(r.reason.orEmpty().contains("using snapshot"), r.reason)
    }

    @Test
    fun expiredSnapshotIsNotTrustedAsCurrent() {
        var online = true
        val snap = MemSnapshot()
        val store = CrlStore(fetcher = { if (online) body to 60L else error("offline") }, snapshotStore = snap)
        store.revocation(nowMs = 1000L)
        online = false
        // 快照保存于 t=1000ms；8 天后离线 → 超过 7 天上限 → 不可用（而非拿陈旧列表当现行）
        val r = store.revocation(nowMs = 1000L + 8 * CrlStore.DAY_MS)
        assertEquals(CrlStore.Source.UNAVAILABLE, r.source)
        assertTrue(r.revokedSerials.isEmpty())
        assertTrue(r.reason.orEmpty().contains("expired"), r.reason)
    }

    @Test
    fun malformedResponseFallsBackInsteadOfThrowing() {
        var snap: CrlStore.SnapshotStore.Snapshot? = CrlStore.SnapshotStore.Snapshot(body, 1_000L)
        val store = CrlStore(
            fetcher = { "{not json" to 60L },
            snapshotStore = object : CrlStore.SnapshotStore {
                override fun load() = snap
                override fun save(b: String) {
                    snap = CrlStore.SnapshotStore.Snapshot(b, 1_000L)
                }
            },
        )
        val r = store.revocation(nowMs = 2000L)
        assertEquals(CrlStore.Source.SNAPSHOT, r.source)
        assertEquals(setOf("aabbcc"), r.revokedSerials)
        // 损坏响应不得覆盖快照
        assertEquals(body, snap?.body)
    }

    @Test
    fun snapshotWithoutTimestampIsUsed() {
        val snap = object : CrlStore.SnapshotStore {
            override fun load() = CrlStore.SnapshotStore.Snapshot(body, null)
            override fun save(b: String) {}
        }
        val r = CrlStore(fetcher = { error("offline") }, snapshotStore = snap).revocation(nowMs = Long.MAX_VALUE / 2)
        assertEquals(CrlStore.Source.SNAPSHOT, r.source)
        assertEquals(setOf("aabbcc"), r.revokedSerials)
    }

    // ---- 2026-12-15 审计返修：时钟回拨 ----

    @Test
    fun clockSetBackInvalidatesTheCachedList() {
        // 年龄为负时无从判断新鲜度：不得继续把缓存当 LIVE，应重新拉取
        var fetched = 0
        val store = CrlStore(fetcher = { fetched++; body to 60L })
        assertEquals(CrlStore.Source.LIVE, store.revocation(nowMs = 10 * CrlStore.DAY_MS).source)
        assertEquals(1, fetched)
        assertEquals(CrlStore.Source.LIVE, store.revocation(nowMs = 10 * CrlStore.DAY_MS - 3_600_000L).source)
        assertEquals(2, fetched, "回拨后的读取必须重新拉取，而不是沿用缓存")
    }

    @Test
    fun clockSetBackMakesTheSnapshotAgeUnknown() {
        // 快照「保存于未来」：无法确认仍在保质期内 → 不采用（降级可见，而非把陈旧列表当现行）
        val snap = object : CrlStore.SnapshotStore {
            override fun load() = CrlStore.SnapshotStore.Snapshot(body, 1_000L)
            override fun save(b: String) {}
        }
        val r = CrlStore(fetcher = { error("offline") }, snapshotStore = snap).revocation(nowMs = 500L)
        assertEquals(CrlStore.Source.UNAVAILABLE, r.source)
        assertTrue(r.revokedSerials.isEmpty())
        assertTrue(r.reason.orEmpty().contains("clock"), r.reason)
    }
}
