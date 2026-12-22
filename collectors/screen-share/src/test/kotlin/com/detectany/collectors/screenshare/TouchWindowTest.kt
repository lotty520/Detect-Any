package com.detectany.collectors.screenshare

import com.detectany.core.model.Confidence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TouchWindowTest {
    private val window = TouchWindow()

    private fun touch(flags: Int, sdk: Int = 35, virtual: Boolean = false, synthetic: Boolean = false) =
        window.record(10, 10, true, flags, sdk, virtual, synthetic)

    @Test fun accessibilityFlagIsIndependentOfFocusAndRequiresStrictThreshold() {
        repeat(9) { touch(0x800) }
        repeat(20) { touch(0x40000000) }
        assertTrue(window.snapshot(10).findings().isEmpty())
        touch(0)
        assertEquals(0.3f, window.snapshot(10).accessibilityRatio)
        assertTrue(window.snapshot(10).findings().isEmpty())
        touch(0x40000800)
        val finding = window.snapshot(10).findings().single()
        assertEquals("input.accessibility_ratio", finding.ruleId)
        assertEquals(Confidence.C, finding.confidence)
    }

    @Test fun directWinsAndOnlyPartialRequiresApi29() {
        touch(2, sdk = 28)
        assertTrue(window.snapshot(10).findings().isEmpty())
        touch(3)
        val direct = window.snapshot(10).findings().single()
        assertEquals("overlay.touch_obscured", direct.ruleId)
        assertEquals(Confidence.C, direct.confidence)
        assertEquals("1", direct.raw["directEvents"])
        assertEquals("0", direct.raw["partialEvents"])
        touch(1, sdk = 24)
        touch(2, sdk = 29)
        val both = window.snapshot(10).findings().single()
        assertEquals("2", both.raw["directEvents"])
        assertEquals("1", both.raw["partialEvents"])
    }

    @Test fun inputRatiosRemainIndependent() {
        repeat(15) { touch(0, virtual = true) }
        repeat(15) { touch(0, synthetic = true) }
        assertTrue(window.snapshot(10).findings().isEmpty())
        touch(0, virtual = true)
        assertEquals("input.synthetic_ratio", window.snapshot(10).findings().single().ruleId)
    }

    @Test fun durationExcludesTransitionsGapsAndDifferentGestures() {
        fun sample(time: Long, flags: Int, start: Long = 10) =
            window.record(time, start, time == start, flags, 35, false, false)
        sample(10, 1)
        sample(40, 1)
        sample(50, 2)
        sample(70, 2)
        sample(80, 0)
        sample(90, 2)
        sample(110, 1)
        sample(2000, 1, start = 2000)
        val raw = window.snapshot(4000).findings().single().raw
        assertEquals("8", raw["total"])
        assertEquals("2", raw["gestures"])
        assertEquals("2", raw["directGestures"])
        assertEquals("1", raw["partialGestures"])
        assertEquals("30", raw["directDurationMs"])
        assertEquals("20", raw["partialDurationMs"])
    }

    @Test fun expiresWithoutNewEventsAndResetsOnStop() {
        touch(2)
        val snapshot = window.snapshot(60_010)
        assertEquals(1, snapshot.partialGestures)
        assertEquals(0L, snapshot.partialDurationMs)
        assertTrue(window.snapshot(60_011).findings().isEmpty())
        touch(1)
        window.reset()
        assertEquals(0, window.snapshot(10).total)
    }

    @Test fun truncatedGestureUsesOnlyRetainedSamples() {
        for (i in 0L..200L) window.record(i, 0, i == 0L, if (i == 0L) 2 else 1, 35, false, false)
        val snapshot = window.snapshot(200)
        assertEquals(200, snapshot.total)
        assertEquals(1, snapshot.directGestures)
        assertEquals(199L, snapshot.directDurationMs)
        assertEquals(0, snapshot.partialEvents)
    }
}
