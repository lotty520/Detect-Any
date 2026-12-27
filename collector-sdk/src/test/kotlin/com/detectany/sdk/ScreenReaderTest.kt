package com.detectany.sdk

import com.detectany.core.nativeplatform.views.screen.Access
import com.detectany.core.nativeplatform.views.screen.DebugViews
import com.detectany.core.nativeplatform.views.screen.DisplayEventWindow
import com.detectany.core.nativeplatform.views.screen.DisplayView
import com.detectany.core.nativeplatform.views.screen.Endpoints
import com.detectany.core.nativeplatform.views.screen.RecordingState
import com.detectany.core.nativeplatform.views.screen.TouchWindow
import com.detectany.protocol.Wire
import com.detectany.protocol.platformtrial.*
import com.detectany.sdk.internal.ScreenReader
import org.junit.Assert.*
import org.junit.Test

class ScreenReaderTest {
    private val marker = "scrcpy"

    @Test fun immutableApprovedInputs() {
        val names = linkedSetOf("local.first", "local.second")
        val session = ScreenSession(7, marker, names)
        names.clear()
        assertEquals(listOf("local.first", "local.second"), session.packages.toList())
        assertNull(session.touch())
        assertThrows(IllegalArgumentException::class.java) { ScreenSession(7, "abcdef") }
        assertThrows(IllegalArgumentException::class.java) { ScreenSession(0, marker) }
        for (name in listOf("", "x.y/z", "x.\u0000y", "x." + "y".repeat(254))) {
            assertThrows(IllegalArgumentException::class.java) { ScreenSession(7, marker, setOf(name)) }
        }
        fun table(n: Int) = ScreenSession(7, marker, (1..n).map { "app.p$it" }.toSet())
        assertEquals(256, table(256).packages.size)
        assertThrows(IllegalArgumentException::class.java) { table(257) }
    }

    @Test fun pauseReplacementAndAmbiguityDiscardPriorInput() {
        var events = 0
        val state = ForegroundOwners<Any> { events = 0 }
        val first = Any()
        val second = Any()
        assertNull(state.snapshot { error("inactive") })
        assertTrue(state.resume(first))
        events = 3
        assertFalse(state.resume(first))
        assertEquals(3,state.snapshot { events })
        assertNull(state.snapshot {
            val before = events
            assertTrue(state.pause(first))
            assertTrue(state.resume(second))
            before
        })
        assertEquals(0,state.snapshot { events })
        assertFalse(state.single(first))
        assertTrue(state.single(second))
        events = 1
        state.resume(first)
        assertNull(state.snapshot { error("ambiguous") })
        state.pause(second)
        assertEquals(0,state.snapshot { events })
        state.pause(first)
        assertNull(state.snapshot { events })
    }

    @Test fun serviceStatusAndOrder() {
        val packages = linkedSetOf("local.one", "local.hidden", "local.two")
        val none = ScreenReader.remote(emptySet(), { error("query") }, { error("settings") })
        assertEquals(Apps.APPS_NOT_CONFIGURED, none.state)
        val hidden = ScreenReader.remote(packages, { false }, { error("settings") })
        assertEquals(Apps.APPS_CONFIGURED, hidden.state)
        assertTrue(hidden.services.isEmpty())
        var reads = 0
        fun visible(settings: () -> String?) = ScreenReader.remote(packages, { it != "local.hidden" }, settings)
        val normal = visible { reads++; "local.two/.Service" }
        assertEquals(1, reads)
        assertEquals(listOf(Service.SERVICE_NOT_LISTED, Service.SERVICE_ENABLED), normal.services)
        assertEquals(listOf(Service.SERVICE_ENABLED, Service.SERVICE_UNKNOWN),
            visible { "bad:local.one/.Service" }.services)
        for (result in listOf(visible { throw SecurityException() }, visible { null }, visible { "x".repeat(65537) })) {
            assertEquals(List(2) { Service.SERVICE_UNKNOWN }, result.services)
        }
        val denied = ScreenReader.remote(packages, { if (it == "local.two") throw SecurityException() else true },
            { error("must not publish a partial list") })
        assertEquals(Apps.APPS_UNAVAILABLE, denied.state)
        assertTrue(denied.services.isEmpty())
    }

    private fun capture(prefix: String, count: Int, events: Int): ByteArray {
        val display = DisplayView { it == marker }
        val frame = DisplayView.Frame(listOf(DisplayView.Panel(0, prefix), DisplayView.Panel(4, marker)),
            4, DisplayView.Video(DisplayView.Route.DEFAULT))
        val apps = ScreenReader.remote((1..count).map { "$prefix.p$it" }.toSet(), { true },
            { "$prefix.p1/.Private" })
        val touch = TouchWindow()
        val history = DisplayEventWindow { 1000L }
        repeat(events) {
            touch.record(1, 1, true, 0x801, 35, true, false)
            history.record(DisplayEventWindow.Kind.ADDED)
        }
        return ScreenReader.encode(RecordingState.UNKNOWN, display.compare(frame, frame), null,
            Endpoints(Access.UNAVAILABLE), apps, if (events == 0) null else touch.snapshot(1),
            DebugViews.sample(35) { 0 }, history.snapshot()).data
    }

    @Test fun boundedAnonymousSnapshot() {
        val bytes = capture("first", 64, 128)
        assertArrayEquals(bytes, capture("second", 64, 128))
        assertTrue(bytes.size <= 512)
        val sample = Wire.screenTrial(bytes)
        assertEquals(64, sample.servicesCount)
        assertEquals(Service.SERVICE_ENABLED, sample.getServices(0))
        assertTrue(sample.selfTool)
        assertEquals(128, sample.accessibility)
        assertEquals(128, sample.added)
        assertEquals(Input.INPUT_UNAVAILABLE, sample.input)
        assertEquals(Pointer.POINTER_UNAVAILABLE, sample.pointer)
        assertEquals(Reading.READING_UNKNOWN, sample.usb)
    }

    @Test fun overflowNeverPublishesPartialServicesOrHistory() {
        val sample = Wire.screenTrial(capture("test", 65, 201))
        assertEquals(Apps.APPS_UNAVAILABLE, sample.apps)
        assertEquals(0, sample.servicesCount)
        assertEquals(History.HISTORY_TRUNCATED, sample.history)
        assertEquals(0, sample.added)
        assertEquals(200, sample.total)
        assertEquals(200, sample.direct)
        assertEquals(200, sample.virtual)
        val missing = Wire.screenTrial(capture("test", 0, 0))
        assertTrue(missing.touchUnavailable)
        assertEquals(0, missing.total)
    }
}
