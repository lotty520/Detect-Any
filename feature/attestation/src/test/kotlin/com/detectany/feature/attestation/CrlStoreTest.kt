package com.detectany.feature.attestation

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Test revocation parsing, throttling and offline snapshots. */
class CrlStoreTest {

    private val body = """
        {"entries": {"aabbcc": {"status": "REVOKED", "reason": "KEY_COMPROMISE"}, "112233": {"status": "SUSPENDED"}}, "validUntil": "2026-12-01"}
    """.trimIndent()

    /** Simulate persisted bytes and modification time in memory. */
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
        // Reuse a successful response during the refresh interval.
        store.revokedSerials(nowMs = 2000L)
        assertEquals(1, fetched)
        // A forced refresh bypasses throttling.
        store.revokedSerials(nowMs = 2000L, force = true)
        assertEquals(2, fetched)
    }

    @Test
    fun offlineFallsBackToSnapshot() {
        var online = true
        val snap = MemSnapshot()
        val store = CrlStore(fetcher = { if (online) body to 60L else error("offline") }, snapshotStore = snap)
        // Store the first successful online response.
        assertEquals(setOf("aabbcc"), store.revokedSerials(nowMs = 1000L))
        assertTrue(snap.saved != null)
        // An offline snapshot remains usable after two days.
        online = false
        assertEquals(setOf("aabbcc"), store.revokedSerials(nowMs = 2 * CrlStore.DAY_MS))
    }

    // Expose the difference between a clear check and an unavailable check.

    @Test
    fun liveFetchReportsLiveSource() {
        val store = CrlStore(fetcher = { body to 60L })
        val r = store.revocation(nowMs = 1000L)
        assertEquals(CrlStore.Source.LIVE, r.source)
        assertEquals(setOf("aabbcc"), r.revokedSerials)
        assertNull(r.reason)
        // A cached live response retains its source during the refresh interval.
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
        // Back off after failure to avoid repeated delays while offline.
        store.revocation(nowMs = 2000L)
        assertEquals(1, fetches)
        // Retry when the backoff ends.
        store.revocation(nowMs = 1000L + CrlStore.DEFAULT_FAILURE_BACKOFF_MS + 1)
        assertEquals(2, fetches)
        // Force a retry during backoff.
        store.revocation(nowMs = 3000L, force = true)
        assertEquals(3, fetches)
    }

    @Test
    fun slowFetchNeverBlocksTheScanPath() {
        // Bound the caller wait even if the network hangs.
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
            assertTrue(elapsedMs < 900, "Network access blocked the caller for ${elapsedMs}ms")
            assertEquals(CrlStore.Source.UNAVAILABLE, r.source)
            assertTrue(r.reason.orEmpty().contains("still in progress"), r.reason)
        } finally {
            release.set(true)
        }
        // The next call sees live data once background work finishes.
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
        return store.revocation(nowMs = System.currentTimeMillis()).also { error("Background fetch exceeded 5 seconds: $it") }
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
        // An eight-day-old snapshot exceeds the seven-day freshness window.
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
        // A corrupt response cannot replace a valid snapshot.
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

    // Clock rollback.

    @Test
    fun clockSetBackInvalidatesTheCachedList() {
        // A negative cache age cannot establish freshness.
        var fetched = 0
        val store = CrlStore(fetcher = { fetched++; body to 60L })
        assertEquals(CrlStore.Source.LIVE, store.revocation(nowMs = 10 * CrlStore.DAY_MS).source)
        assertEquals(1, fetched)
        assertEquals(CrlStore.Source.LIVE, store.revocation(nowMs = 10 * CrlStore.DAY_MS - 3_600_000L).source)
        assertEquals(2, fetched, "Refresh after clock rollback")
    }

    @Test
    fun clockSetBackMakesTheSnapshotAgeUnknown() {
        // Reject future timestamps and report the coverage gap.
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
