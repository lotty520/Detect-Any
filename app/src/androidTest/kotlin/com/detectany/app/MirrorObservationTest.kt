package com.detectany.app

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class MirrorObservationTest {
    @Test fun eventsAndTruncation() {
        val watch = MirrorObservation { 0 }
        val released = AtomicInteger()
        watch.attach({}, { released.incrementAndGet() })
        assertTrue(watch.snapshot().contains("OK counts=0,0,0,0,0,0"))
        watch.onDisplayAdded(1)
        watch.onDisplayRemoved(1)
        repeat(125) { watch.onDisplayChanged(0) }
        assertTrue(watch.snapshot().contains("OK counts=0,0,125,1,1,0"))
        watch.onDisplayChanged(2)
        assertTrue(watch.snapshot().contains("OK counts=0,0,125,1,1,1"))
        watch.onDisplayAdded(0)
        assertTrue(watch.snapshot().contains("TRUNCATED counts=0,0,125,1,1,1"))
        assertEquals(1, released.get())
    }

    @Test fun interruptedLateAndRecreated() {
        for (end in listOf(44_999L, 45_000L, 45_001L, -1L)) {
            var now = 0L
            val watch = MirrorObservation { now }
            val calls = AtomicInteger()
            watch.attach({}, { calls.incrementAndGet() })
            assertTrue(runCatching { watch.attach({}, {}) }.isFailure)
            now = end
            watch.onDisplayAdded(0)
            assertEquals(end == 44_999L, watch.snapshot().contains("OK counts=1"))
            List(4) { Thread { watch.interrupt() }.apply { start() } }.forEach { it.join() }
            assertEquals(1, calls.get())
            val old = watch.snapshot()
            val fresh = MirrorObservation { 0 }
            fresh.attach({}, {})
            watch.onDisplayChanged(0)
            watch.press(true)
            assertEquals(old, watch.snapshot())
            assertTrue(fresh.snapshot().contains("OK counts=0,0,0,0,0,0"))
            fresh.close()
        }
    }

    @Test fun failedOrUnknownIsNotAnIdleControl() {
        val watch = MirrorObservation()
        watch.attach({ throw SecurityException() }, {})
        assertTrue(watch.snapshot().startsWith("watch=UNAVAILABLE"))
        assertEquals("unknown", projectionState(sequenceOf("permission denied")))
        assertEquals("unknown", projectionState(emptySequence()))
        assertEquals("active", projectionState(sequenceOf("TYPE_SCREEN_CAPTURE")))
        assertEquals("idle", projectionState(sequenceOf("null")))
    }
}
