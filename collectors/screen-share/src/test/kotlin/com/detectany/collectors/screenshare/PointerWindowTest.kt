package com.detectany.collectors.screenshare

import kotlin.test.*

class PointerWindowTest {
    private val window = PointerWindow().apply { reset(0) }
    private fun state(now: Long, vararg devices: Int) = window.state(now, window.generation(), devices.toList())

    @Test fun ageAndWindowEdges() {
        window.record(5, 9)
        assertEquals("CANDIDATE", state(5, 9))
        assertEquals("CANDIDATE", state(60005, 9))
        assertEquals("INSUFFICIENT", state(60006, 9))
        assertEquals("INSUFFICIENT", state(4, 9))
        repeat(199) { window.record(6, null) }
        assertEquals("CANDIDATE", state(7, 9))
        window.record(7, null)
        assertEquals("NONE", state(7, 9))
    }

    @Test fun ambiguousAndStaleInput() {
        window.record(10, 8)
        assertEquals("NONE", state(11, 9))
        assertEquals("UNKNOWN", state(11, 8, 9))
        val old = window.generation()
        window.reset(12)
        window.record(11, 8)
        assertEquals("UNKNOWN", window.state(12, old, listOf(8)))
        assertEquals("INSUFFICIENT", state(14, 8))
        window.record(15, 8)
        window.record(14, 8)
        assertEquals("INSUFFICIENT", state(16, 8))
        window.reset(null)
        window.record(20, 8)
        assertEquals("UNKNOWN", state(20, 8))
    }
}
