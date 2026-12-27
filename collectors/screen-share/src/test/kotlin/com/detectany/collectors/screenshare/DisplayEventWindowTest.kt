package com.detectany.collectors.screenshare

import com.detectany.core.nativeplatform.views.screen.DisplayEventWindow
import com.detectany.core.nativeplatform.views.screen.DisplayEventWindow.Kind
import com.detectany.core.model.CollectorResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DisplayEventWindowTest {
    private var now = 0L
    private val window = DisplayEventWindow { now }

    private fun counts(added: Int, removed: Int, changed: Int) = mapOf(
        "screen.displayEvents" to "ACTIVE", "screen.displayAdded" to added.toString(),
        "screen.displayRemoved" to removed.toString(), "screen.displayChanged" to changed.toString(),
    )

    @Test fun independentRemovalsAndStableScans() {
        assertEquals(counts(0, 0, 0), window.snapshot())
        window.record(Kind.REMOVED)
        val earlier = window.snapshot()
        now++
        window.record(Kind.ADDED)
        window.record(Kind.REMOVED)
        window.record(Kind.CHANGED)
        assertEquals(counts(0, 1, 0), earlier)
        now = 59_999
        repeat(2) { assertEquals(counts(1, 2, 1), window.snapshot()) }
        now = 60_000
        assertEquals(counts(1, 1, 1), window.snapshot())
        now++
        assertEquals(counts(0, 0, 0), window.snapshot())
    }

    @Test fun overflowCannotPublishPartialCounts() {
        window.record(Kind.ADDED)
        now++
        repeat(127) { window.record(Kind.CHANGED) }
        assertEquals(counts(1, 0, 127), window.snapshot())
        window.record(Kind.REMOVED)
        now = 59_999
        assertEquals(mapOf("screen.displayEvents" to "TRUNCATED"), window.snapshot())
        now++
        assertEquals(counts(0, 1, 127), window.snapshot())
    }

    @Test fun observationsDoNotCreateEvidenceOrChangeCoverage() {
        val signals = ScreenSignals()
        assertTrue(signals.result().meta.isEmpty())
        window.record(Kind.ADDED)
        val result = signals.result(window.snapshot())
        assertEquals(CollectorResult.Status.BLOCKED, result.status)
        assertTrue(result.findings.isEmpty())
        signals.endpoints { Endpoints(Access.COMPLETE, 1) }
        val existing = signals.result()
        for (meta in listOf(window.snapshot(), mapOf("screen.displayEvents" to "UNAVAILABLE"))) {
            val observed = signals.result(meta)
            assertEquals(existing.status, observed.status)
            assertEquals(existing.findings, observed.findings)
            assertEquals(existing.meta + meta, observed.meta)
        }
    }
}
