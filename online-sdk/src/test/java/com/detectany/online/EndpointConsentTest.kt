package com.detectany.online

import com.detectany.online.OnlineSdk.Tier.*
import com.detectany.protocol.runtimetrial.Quality
import com.detectany.sdk.InstrumentTargets
import com.detectany.sdk.InstrumentTargets.EndpointReader
import com.detectany.sdk.internal.EndpointWindow
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class EndpointConsentTest {
    private fun unavailable(e: InstrumentTargets.Endpoint) {
        assertEquals(Quality.QUALITY_UNAVAILABLE,e.quality)
        assertNull(e.matchedPort)
    }

    @Test fun boundBeforeApprovalAndConsumedOnlyOnce() {
        val calls=AtomicInteger()
        val host=EndpointReader { ms ->
            assertEquals(300,ms)
            calls.incrementAndGet()
            InstrumentTargets.direct(1)
        }
        assertThrows(IllegalArgumentException::class.java) { ScanConsent.candidate(L1,host) }
        for (tier in listOf(L2,L3)) {
            val review=ScanConsent.candidate(tier,host)
            assertNull(review.takeEndpoint())
            assertFalse(review.beginCandidate(tier) {})
            assertTrue(review.approve())
            assertNull(review.takeEndpoint())
            assertFalse(review.beginCandidate(L1) {})
            assertTrue(review.beginCandidate(tier) {})
            val claimed=checkNotNull(review.takeEndpoint())
            assertNull(review.takeEndpoint())
            assertEquals(1,EndpointWindow.observe(claimed,{review.active("integrity",tier)}).matchedPort)
            review.close()
            assertFalse(review.approve())
            unavailable(EndpointWindow.observe(claimed,{review.active("integrity",tier)}))
            val old=ScanConsent.candidate(tier)
            assertTrue(old.approve())
            assertTrue(old.beginCandidate(tier) {})
            assertNull(old.takeEndpoint())
            old.close()
        }
        assertEquals(2,calls.get())
    }

    @Test fun closedOrCancelledBeforeOpeningCannotInvokeHost() {
        for (start in listOf(false,true)) {
            val review=ScanConsent.candidate(L3) { error("Unexpected call") }
            if(start) { assertTrue(review.approve()); assertTrue(review.beginCandidate(L3) {}) }
            review.close()
            assertNull(review.takeEndpoint())
            assertFalse(review.beginCandidate(L3) {})
        }
    }

    @Test fun permissionRecheckedAtWorkerAndPublication() {
        val calls=AtomicInteger()
        val host=EndpointReader { calls.incrementAndGet(); InstrumentTargets.upgraded(65535) }
        val checks=AtomicInteger()
        unavailable(EndpointWindow.observe(host,{checks.incrementAndGet()==1}))
        assertEquals(0,calls.get())
        checks.set(0)
        unavailable(EndpointWindow.observe(host,{checks.incrementAndGet()<3}))
        assertEquals(1,calls.get())
        unavailable(EndpointWindow.observe(host,{throw SecurityException()}))
        assertEquals(1,calls.get())
    }

    @Test fun focusLossInvalidatesEvenAfterResume() {
        val lease=ForegroundLease({true}) { AutoCloseable {} }
        lease.resume()
        assertTrue(lease.endpointAllowed())
        unavailable(EndpointWindow.observe(EndpointReader {
            lease.focus(false)
            lease.focus(true)
            InstrumentTargets.direct(60000)
        },lease::endpointAllowed))
        assertFalse(lease.endpointAllowed())
        lease.close()
        val inactive=ForegroundLease({true}) { AutoCloseable {} }
        assertFalse(inactive.endpointAllowed())
        inactive.close()
    }

    @Test fun lateHostCannotPublishOrStealNextRound() {
        val busy=CountDownLatch(1)
        val release=CountDownLatch(1)
        val finished=CountDownLatch(1)
        try {
            unavailable(EndpointWindow.observe(EndpointReader {
                busy.countDown()
                try {
                    while(release.count>0) try {
                        if(release.await(3,TimeUnit.SECONDS)) break
                        error("Test did not release worker")
                    } catch (_: InterruptedException) { /* Simulate a host ignoring cancellation. */ }
                    InstrumentTargets.direct(65535)
                } finally { finished.countDown() }
            },{true}))
            assertEquals(0L,busy.count)
            unavailable(EndpointWindow.observe(EndpointReader { error("Worker busy") },{true}))
        } finally { release.countDown() }
        assertTrue(finished.await(3,TimeUnit.SECONDS))
        val end=System.nanoTime()+TimeUnit.SECONDS.toNanos(2)
        var result: InstrumentTargets.Endpoint
        do {
            result=EndpointWindow.observe(EndpointReader { InstrumentTargets.direct(1) },{true})
        } while(result.matchedPort==null && System.nanoTime()<end)
        assertEquals(1,result.matchedPort)
    }

    @Test fun invalidPortsAndHostFailures() {
        for (port in listOf(-1,0,65536)) {
            assertThrows(IllegalArgumentException::class.java) { InstrumentTargets.upgraded(port) }
        }
        unavailable(EndpointWindow.observe(EndpointReader { throw java.io.IOException() },{true}))
        assertThrows(IllegalArgumentException::class.java) {
            EndpointWindow.observe(EndpointReader { throw IllegalStateException("private details") },{true})
        }
        assertEquals(Quality.QUALITY_OK,InstrumentTargets.noMatch().quality)
        assertNull(InstrumentTargets.noMatch().matchedPort)
        unavailable(InstrumentTargets.unavailable())
    }
}
