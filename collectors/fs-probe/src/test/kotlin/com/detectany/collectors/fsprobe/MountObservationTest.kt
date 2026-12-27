package com.detectany.collectors.fsprobe

import com.detectany.collectors.fsprobe.MountObservation.Registration
import com.detectany.collectors.fsprobe.MountObservation.Snapshot
import com.detectany.collectors.fsprobe.MountRelations.Comparison
import com.detectany.core.model.*
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

class MountObservationTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val row = "1 0 8:1 / /fixture ro - ext4 fixture ro"
    private val entry = SignatureEntries.FilesystemEntry("example", "fixture", null, Confidence.B, Finding.Category.ROOT_KERNEL)

    private fun source(
        entries: List<SignatureEntries.FilesystemEntry> = listOf(entry),
        mounts: () -> List<String> = { listOf(row) },
        files: () -> List<String> = { listOf("nodev\tfixture", "fixture") },
    ) = MountCollector(mountInfoReader = mounts, filesystemsReader = files, fsEntries = entries,
        deviceModel = { "test" }, stDevPaths = emptyList(), mountChecks = SignatureEntries.MountChecks(devpts = false))

    @Test fun singleRoundAndSameLegacyResult() {
        val calls = mutableListOf<String>()
        val table = mutableListOf(entry)
        val collector = source(table, { calls.add("view"); listOf(row) }, { calls.add("fs"); listOf("fixture", "fixture") })
        val observed = collector.observeOnce(entry)
        table.clear()
        val result = observed.collect(input)
        assertEquals(source().collect(input), result)
        assertEquals(1, result.findings.size)
        assertEquals(1, observed.observation?.count)
        assertEquals(Registration.PRESENT, observed.observation?.registration)
        assertEquals(CollectorResult.Status.BLOCKED, observed.collect(input).status)
        assertEquals(listOf("view", "fs"), calls)
        assertFailsWith<IllegalArgumentException> { source().observeOnce(entry.copy(id = "other")) }
        assertFailsWith<IllegalArgumentException> { source(listOf(entry, entry)).observeOnce(entry) }
    }

    @Test fun independentReadStates() {
        var reads = 0
        fun sample(collector: MountCollector, expected: SignatureEntries.FilesystemEntry? = entry): MountObservation {
            val observed = collector.observeOnce(expected)
            observed.collect(input)
            return checkNotNull(observed.observation)
        }
        val empty = sample(source(mounts = { emptyList() }, files = { reads++; emptyList() }))
        val missing = sample(source(mounts = { throw SecurityException() }, files = { reads++; emptyList() }))
        assertEquals(0, reads)
        assertEquals(Snapshot.EMPTY, empty.snapshot)
        assertEquals(Snapshot.UNAVAILABLE, missing.snapshot)
        assertEquals(Registration.SKIPPED, missing.registration)
        val partial = sample(source(mounts = { listOf(row, "bad") }))
        assertNull(partial.count)
        assertEquals(Snapshot.PARTIAL, partial.snapshot)
        assertEquals(Registration.PRESENT, partial.registration)
        assertEquals(Registration.UNAVAILABLE, sample(source(files = { throw SecurityException() })).registration)
        assertEquals(Registration.EMPTY, sample(source(files = { emptyList() })).registration)
        assertEquals(Registration.ABSENT, sample(source(files = { listOf("fixture2") })).registration)
        assertEquals(Registration.UNCONFIGURED, sample(source(emptyList()), null).registration)
        assertEquals(65535, MountObservation.from(65535, 65535, Registration.EMPTY).count)
        val large = MountObservation.from(65536, 65536, Registration.EMPTY)
        assertNull(large.count)
        assertEquals(Snapshot.OVER_LIMIT, large.snapshot)
    }

    @Test fun concurrentRoundsKeepSeparateSamples() {
        val n = AtomicInteger()
        val collector = source(mounts = { List(n.incrementAndGet()) { row } })
        val pool = Executors.newFixedThreadPool(2)
        try {
            val calls = List(4) {
                pool.submit<Int> {
                    val round = collector.observeOnce(entry)
                    round.collect(input)
                    checkNotNull(round.observation?.count)
                }
            }
            assertEquals(listOf(1, 2, 3, 4), calls.map { it.get(3, TimeUnit.SECONDS) }.sorted())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test fun boundComparisonsPreserveReadOrderAndIgnoreIncompletePartitions() {
        val model = SignatureEntries.DeviceBaselineEntry("test", 5, linkedMapOf("a" to 1L, "b" to 2L, "c" to 3L))
        val calls = mutableListOf<String>()
        val rows = listOf("2 1 8:2 / /vendor ro - ext4 fixture ro",
            "1 0 8:1 / / ro - ext4 fixture ro", "3 1 8:3 / /data ro - unknown fixture ro")
        fun collector(lines: List<String>) = MountCollector(
            mountInfoReader = { calls.add("view"); lines }, deviceModel = { "test" },
            baselineLookup = { model }, stDevPaths = model.stDev.keys.toList(),
            statSampler = { calls.add(it); when (it) { "a" -> 1L; "b" -> 9L; else -> null } },
            statfsSampler = { calls.add(it); if (it == "/") longArrayOf() else longArrayOf(0, 0, 1, 0, 0) },
            fsEntries = listOf(entry), filesystemsReader = { calls.add("fs"); emptyList() },
        )
        val raw = collector(rows).collect(input)
        val reference = calls.toList()
        calls.clear()
        val round = collector(rows).observeRelations(entry, model, emptyList())
        assertEquals(raw, round.collect(input))
        assertEquals(reference, calls)
        assertEquals(listOf("view", "a", "b", "c", "/vendor", "/", "fs"), calls)
        val facts = checkNotNull(round.relations)
        assertEquals(listOf(Comparison.SAME, Comparison.DIFFERENT, Comparison.UNAVAILABLE), facts.devices)
        assertEquals(listOf(4, 1, 2), facts.partitions.keys.toList())
        assertEquals(listOf(Comparison.DIFFERENT, Comparison.UNAVAILABLE, Comparison.UNSUPPORTED),
            facts.partitions.values.toList())
        assertEquals(MountRelations.CaState.UNCONFIGURED, facts.caState)
        calls.clear()
        val partial = collector(rows + "broken").observeRelations(entry, model, emptyList())
        partial.collect(input)
        assertEquals(listOf("view", "a", "b", "c", "fs"), calls)
        assertEquals(facts.devices, partial.relations?.devices)
        assertTrue(checkNotNull(partial.relations).partitions.isEmpty())
        val reordered = model.copy(stDev = model.stDev.entries.reversed().associate { it.toPair() })
        val wrong = collector(rows).observeRelations(entry, reordered, emptyList())
        assertEquals(raw, wrong.collect(input))
        assertNull(wrong.relations)
    }
}
