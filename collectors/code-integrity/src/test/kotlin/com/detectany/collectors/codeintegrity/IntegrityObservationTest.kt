package com.detectany.collectors.codeintegrity

import com.detectany.core.model.*
import kotlin.test.*

class IntegrityObservationTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)

    @Test fun unlocatedAndBlockedStayDistinctAndSingleUse() {
        var calls = 0
        val round = CodeIntegrityCollector(ownLib = { calls++; null }).observeOnce()
        assertEquals(CollectorResult.Status.DEGRADED, round.collect(input).status)
        val sample = assertNotNull(round.observation)
        assertEquals(IntegrityObservation.State.UNLOCATED, sample.state)
        assertTrue(sample.entries.isEmpty())
        assertEquals(CollectorResult.Status.BLOCKED, round.collect(input).status)
        assertSame(sample, round.observation)
        assertEquals(1, calls)
        val failed = CodeIntegrityCollector(ownLib = { throw SecurityException("private") }).observeOnce()
        assertEquals(CollectorResult.Status.BLOCKED, failed.collect(input).status)
        assertEquals(IntegrityObservation.State.FAILED, failed.observation?.state)
        val quick = CodeIntegrityCollector(ownLib = { null }).observeOnce()
        quick.collect(input.copy(tier = ScanTier.L1))
        assertNull(quick.observation)
    }

    @Test fun shortComparisonsAndOverflowCannotPublish() {
        val sample = IntegrityObservation().apply { state = IntegrityObservation.State.LOCATED }
        sample.compare(0, true, false)
        sample.compare(1, true, true)
        assertEquals(5, sample.entries.size)
        assertEquals(IntegrityObservation.Entry.DIFFERENT, sample.entries[0])
        assertEquals(IntegrityObservation.Entry.EQUAL, sample.entries[1])
        assertEquals(IntegrityObservation.Entry.UNAVAILABLE, sample.entries[2])
        repeat(64) { sample.slot(1, IntegrityObservation.Target.UNRESOLVED) }
        assertTrue(sample.valid)
        sample.slot(1, IntegrityObservation.Target.UNAVAILABLE)
        assertFalse(sample.valid)
        val short = IntegrityObservation()
        short.compare(0, false, false)
        assertFalse(short.valid)
        assertEquals(5, (1..5).map { IntegrityAnalyzer.localSymbol(true, it) }.distinct().size)
        assertEquals(6, (1..6).map { IntegrityAnalyzer.localSymbol(false, it) }.distinct().size)
    }
}
