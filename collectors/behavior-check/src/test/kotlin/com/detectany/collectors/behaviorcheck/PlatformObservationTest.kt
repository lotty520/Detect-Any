package com.detectany.collectors.behaviorcheck

import kotlin.test.Test
import kotlin.test.assertEquals

class PlatformObservationTest {
    @Test fun eachScanStartsWithUnavailableSummaries() {
        val first = BehaviorCheckCollector.PostureSummary().apply { sim = "LOADED"; battery = "present=true" }
        val next = BehaviorCheckCollector.PostureSummary()
        assertEquals("n/a", next.sim)
        assertEquals("n/a", next.battery)
        assertEquals("LOADED", first.sim)
    }

    @Test fun localRelationsPreserveCoverage() {
        val facts = PostureObservation()
        val rows = AccessibilityEvidence.collect(
            { (0..65).joinToString(":") { "pkg$it/.Service" } }, { throw SecurityException() }, facts = facts,
        )
        assertEquals(66, rows.findings.size)
        assertEquals(List(65) { 0 }, facts.services)
        assertEquals("pkg0", facts.localPackage(0))
    }
}
