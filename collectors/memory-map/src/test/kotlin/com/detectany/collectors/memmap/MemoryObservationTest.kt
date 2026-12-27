package com.detectany.collectors.memmap

import com.detectany.core.model.*
import kotlin.test.*

class MemoryObservationTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val row = "1000-2000 r-xp 0 00:00 0 /memfd:libzygisk"

    @Test fun oneRoundPreservesOrderAndCombinedLabels() {
        val calls = mutableListOf<String>()
        val source = MemoryMapCollector(
            solist = { calls.add("loader"); listOf("outside.so\t8192") },
            mapsReader = { calls.add("maps"); listOf(row) },
            smapsReader = { calls.add("smaps"); emptyList() },
            rwxProbe = { calls.add("probe"); 1 },
            fdNames = { calls.add("files"); listOf("/data/adb/fixture") },
            installation = { calls.add("install"); throw SecurityException() },
        )
        val expected = source.collect(input)
        calls.clear()
        val round = source.observeOnce()
        assertEquals(expected, round.collect(input))
        val facts = assertNotNull(round.observation)
        assertEquals(1, facts.labels.single().backing)
        assertEquals(1, facts.labels.single().fragment)
        assertEquals(1, facts.descriptors)
        assertEquals(1, facts.uncovered)
        assertFalse(facts.reviewed)
        assertEquals(CollectorResult.Status.BLOCKED, round.collect(input).status)
        assertSame(facts, round.observation)
        assertEquals(listOf("loader", "maps", "smaps", "probe", "files", "install"), calls)
    }

    @Test fun missingAndUnavailableAreDistinct() {
        var calls = 0
        fun round(rows: List<String>) = MemoryMapCollector(mapsReader = { rows }, solist = { emptyList() },
            smapsReader = { calls++; emptyList() }, fdNames = { emptyList() }, rwxProbe = { -1 },
            installation = { calls++; null to null }).observeOnce()
        val limited = round(listOf("1000-2000 r-xp 0 00:00 0"))
        assertEquals(CollectorResult.Status.DEGRADED, limited.collect(input).status)
        assertEquals(1, limited.observation?.execAnon)
        assertEquals(MemoryObservation.Visibility.UNAVAILABLE, limited.observation?.visibility)
        val failed = round(listOf(row, "invalid"))
        assertEquals(CollectorResult.Status.BLOCKED, failed.collect(input).status)
        assertEquals(MemoryObservation.Visibility.FAILED, failed.observation?.visibility)
        assertTrue(assertNotNull(failed.observation).labels.isEmpty())
        assertEquals(0, calls)
    }

    @Test fun overflowRejectsOnlyTheComparison() {
        for (size in listOf(64, 65)) {
            val round = MemoryMapCollector(mapsReader = { List(size) { row } }, solist = { emptyList() },
                smapsReader = { emptyList() }, fdNames = { emptyList() }, rwxProbe = { 1 }).observeOnce()
            assertEquals(size * 2, round.collect(input).findings.size)
            assertEquals(size == 64, round.observation != null)
        }
    }
}
