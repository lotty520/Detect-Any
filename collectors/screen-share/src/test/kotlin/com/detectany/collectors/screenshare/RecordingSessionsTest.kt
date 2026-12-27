package com.detectany.collectors.screenshare

import com.detectany.core.nativeplatform.views.screen.RecordingState.*
import kotlin.test.*

class RecordingSessionsTest {
    private var time = 10L
    private val sessions = RecordingSessions { time++ }

    @Test fun initialValueAndRegistrationRace() {
        val first = sessions.start { VISIBLE to AutoCloseable {} }
        val frozen = sessions.snapshot()
        assertEquals(VISIBLE, frozen.state)
        val second = sessions.start { callback ->
            callback(NOT_VISIBLE)
            VISIBLE to AutoCloseable {}
        }
        first.close()
        assertEquals(NOT_VISIBLE, sessions.snapshot().state)
        assertTrue(sessions.snapshot().fromCallback)
        assertEquals(10L, frozen.changedAt)
        second.close()
        assertEquals(UNKNOWN, sessions.snapshot().state)
    }

    @Test fun failedUnregisterAndLateCallbacks() {
        lateinit var late: (RecordingState) -> Unit
        var calls = 0
        val old = sessions.start {
            late = it
            VISIBLE to AutoCloseable { calls++; error("private") }
        }
        old.close()
        old.close()
        val failed = sessions.start { throw SecurityException("private") }
        late(VISIBLE)
        assertEquals(UNAVAILABLE, sessions.snapshot().state)
        assertEquals(1, calls)
        val next = sessions.start { UNKNOWN to AutoCloseable {} }
        failed.close()
        late(VISIBLE)
        assertEquals(UNKNOWN, sessions.snapshot().state)
        next.close()
    }

    @Test fun oldPlatform() {
        for (api in listOf(24, 34)) assertEquals(UNSUPPORTED, ScreenRecordingMonitor.snapshot(api).state)
        assertEquals(UNKNOWN, ScreenRecordingMonitor.snapshot(35).state)
    }
}
