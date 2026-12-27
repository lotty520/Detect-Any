package com.detectany.collectors.screenshare

import kotlin.test.Test
import kotlin.test.assertEquals

class PlatformObservationTest {
    @Test fun localRelationsPreserveCoverage() {
        val facts = ScreenObservation()
        val rows = remoteApps(mapOf("a.b" to "one", "a.c" to "two"), { true }, { "a.b/.Service" }, facts)
        assertEquals(listOf("ENABLED", "NOT_LISTED"), facts.services)
        assertEquals(listOf("B", "C"), rows.map { it.confidence.name })
        facts.capture(mapOf("screen.input" to "NONE", "unrelated" to "hidden"), emptyMap())
        assertEquals(null, facts["unrelated"])
        assertEquals("NONE", facts["screen.input"])
        for (total in 1..200) for (i in 0..total) {
            facts.touch(InputEventMonitor.Snapshot(total, i.toFloat() / total, 0f, 0f, null, 0, 0, 0, 0, 0, 0, 0))
            assertEquals(i, facts.accessibility)
        }
    }
}
