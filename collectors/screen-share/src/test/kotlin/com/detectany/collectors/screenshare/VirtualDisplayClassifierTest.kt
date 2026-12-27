package com.detectany.collectors.screenshare

import com.detectany.core.nativeplatform.views.screen.DisplayView.Frame
import com.detectany.core.nativeplatform.views.screen.DisplayView.Panel
import com.detectany.core.nativeplatform.views.screen.DisplayView.Route
import com.detectany.core.nativeplatform.views.screen.DisplayView.Video
import kotlin.test.*

class VirtualDisplayClassifierTest {
    private val panels = listOf(Panel(0, "Main"), Panel(1, "External"), Panel(2, "scrcpy"))
    private val frame = Frame(panels, 2, Video(Route.DEFAULT))
    private fun sample(first: Frame, second: Frame = first) = VirtualDisplayClassifier.compare(first, second)

    @Test fun onlyOwnToolPanelIsWeak() {
        val (meta, hits) = sample(frame)
        assertEquals("2", meta["screen.displays"])
        assertEquals("screenshare.virtual_display_posture", hits.single().ruleId)
        assertEquals("C", hits.single().confidence.name)
        assertEquals(setOf("basis", "calibrationV"), hits.single().raw.keys)
        for (self in listOf(null, 0, 1, 7)) assertTrue(sample(frame.copy(self = self)).second.isEmpty())
    }

    @Test fun routingByIdentityNotNames() {
        for (route in listOf(Route.DEFAULT, Route.AVAILABLE, Route.SELECTED, Route.REMOTE)) {
            val other = frame.copy(video = Video(route, 1))
            assertEquals("OTHER", sample(other).first["screen.association"])
            assertEquals(1, sample(other).second.size)
            assertTrue(sample(frame.copy(video = Video(route, 2))).second.isEmpty())
            assertEquals("NONE", sample(frame.copy(video = Video(route))).first["screen.association"])
        }
    }

    @Test fun incompleteOrChangedRouteCannotCorroborate() {
        for (route in listOf(Route.UNKNOWN, Route.UNAVAILABLE, Route.TRUNCATED)) {
            val result = sample(frame.copy(video = Video(route)))
            assertTrue(result.second.isEmpty())
            assertEquals("2", result.first["screen.displays"])
        }
        assertTrue(sample(frame.copy(video = Video(Route.REMOTE, 9))).second.isEmpty())
        assertTrue(sample(frame, frame.copy(video = Video(Route.SELECTED, 1))).second.isEmpty())
        assertTrue(sample(frame, frame.copy(self = 0)).second.isEmpty())
        assertTrue(sample(frame, frame.copy(panels = panels.dropLast(1))).second.isEmpty())
    }

    @Test fun ordinaryAndSimulatedScreensDoNotScore() {
        for (name in listOf("scrcpy TV", "Display", "DualSpace Display", "Overlay #2", null)) {
            val (meta, hits) = sample(frame.copy(panels = listOf(Panel(2, name))))
            assertTrue(hits.isEmpty())
            if (name == "Overlay #2") assertEquals("1", meta["screen.simulated"])
        }
        assertTrue(sample(frame.copy(panels = listOf(Panel(2, "scrcpy", true)))).second.isEmpty())
        assertTrue(sample(frame.copy(panels = null)).second.isEmpty())
    }

    @Test fun mainThreadBudgetIncludesPostingAndRejectsLateResults() {
        for (ms in 99L..101L) {
            assertEquals(ms <= 100, SelfDisplayTracker.withinBudget(ms * 1_000_000))
        }
        assertFalse(SelfDisplayTracker.withinBudget(100_000_001))
    }

    @Test fun remainingEnumerationBounds() {
        for (delta in -1..1) {
            assertEquals(delta > 0, VirtualDisplayClassifier.routeLimitExceeded(64 + delta))
            assertEquals(delta > 0, com.detectany.core.nativeplatform.views.screen.PointerView.deviceLimitExceeded(128 + delta))
        }
    }

    @Test fun displayBounds() {
        for (count in 31..33) {
            val result = sample(frame.copy(panels = List(count) { Panel(it, "panel") }))
            assertEquals(if (count > 32) "TRUNCATED" else "COMPLETE", result.first["screen.display"])
        }
    }
}
