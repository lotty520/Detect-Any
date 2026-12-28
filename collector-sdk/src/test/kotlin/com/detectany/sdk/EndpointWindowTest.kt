package com.detectany.sdk

import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.sdk.InstrumentTargets.Endpoint
import com.detectany.sdk.InstrumentTargets.EndpointReader
import com.detectany.sdk.internal.EndpointWindow
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class EndpointWindowTest {
    @Test fun completedReadImmediatelyAllowsNextRound() {
        var calls = 0
        val reader = EndpointReader {
            calls++
            Endpoint(Quality.QUALITY_NOT_PLANNED, Transport.TRANSPORT_NONE)
        }
        repeat(1_000) { round ->
            val result = EndpointWindow.observe(reader, { true })
            assertEquals("round $round", Quality.QUALITY_NOT_PLANNED, result.quality)
            assertEquals(round + 1, calls)
        }
    }

    @Test fun noPermissionOrNoHostNeverCallsReader() {
        assertEquals(Quality.QUALITY_UNAVAILABLE, EndpointWindow.observe(null, { error("permission") }).quality)
        val denied = EndpointWindow.observe(EndpointReader { error("called") }, { false })
        assertEquals(Quality.QUALITY_UNAVAILABLE, denied.quality)
        assertEquals(Transport.TRANSPORT_NONE, denied.transport)
        assertThrows(IllegalArgumentException::class.java) {
            Endpoint(Quality.QUALITY_UNAVAILABLE, Transport.TRANSPORT_DIRECT)
        }
    }

    @Test fun timedOutHostCannotPublishIntoNextRound() {
        val release = CountDownLatch(1)
        val entered = CountDownLatch(1)
        val finished = CountDownLatch(1)
        val late = EndpointReader {
            entered.countDown()
            try {
                while (true) {
                    try {
                        release.await(3, TimeUnit.SECONDS)
                        break
                    } catch (_: InterruptedException) {
                        // Model a non-interruptible host read.
                    }
                }
                Endpoint(Quality.QUALITY_OK, Transport.TRANSPORT_DIRECT)
            } finally {
                finished.countDown()
            }
        }
        try {
            assertEquals(Quality.QUALITY_UNAVAILABLE, EndpointWindow.observe(late, { true }, 150).quality)
            assertEquals(0L, entered.count)
            val next = EndpointWindow.observe(EndpointReader { error("busy") }, { true })
            assertEquals(Quality.QUALITY_UNAVAILABLE, next.quality)
            assertEquals(Transport.TRANSPORT_NONE, next.transport)
        } finally {
            release.countDown()
            assertTrue(finished.await(2, TimeUnit.SECONDS))
        }
    }
}
