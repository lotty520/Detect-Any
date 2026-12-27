package com.detectany.collectors.virtualenv

import kotlin.test.Test
import kotlin.test.assertEquals

class PlatformObservationTest {
    @Test fun localRelationsPreserveCoverage() {
        val facts = VirtualObservation()
        val input = ContainerInputs("local.app", 12, Reading.read { arrayOf("other") },
            Reading.read { throw SecurityException() }, Reading.read { "/example/local.app" })
        assertEquals("virtual.uid_mismatch", input.baseline(facts).single().ruleId)
        assertEquals(true, facts.missing)
        assertEquals(null, facts.mismatch)
        assertEquals(false, facts.path)
    }
}
