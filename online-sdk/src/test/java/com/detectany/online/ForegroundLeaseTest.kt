package com.detectany.online

import com.detectany.protocol.ObservationV4.*
import org.junit.Assert.*
import org.junit.Test

class ForegroundLeaseTest {
    @Test fun onlyApprovedCandidateForegroundAndNoStaleInput() {
        val consent = ScanConsent.candidate(OnlineSdk.Tier.L2)
        var registered = 0
        var closed = 0
        var token = 0L
        val lease = ForegroundLease({ consent.active("integrity",OnlineSdk.Tier.L2) }) {
            token = it
            registered++
            AutoCloseable { closed++ }
        }
        lease.resume()
        assertEquals(0,registered)
        assertTrue(consent.approve())
        lease.resume()
        assertEquals(0,registered)
        assertTrue(consent.beginCandidate(OnlineSdk.Tier.L2,lease::close))
        lease.resume()
        lease.resume()
        assertEquals(1,registered)
        val previous = token
        assertEquals(State.PARTIAL,lease.input(token,emptyList()).state)
        lease.record(token,2,false,7,true)
        assertEquals("2,false,7,true",lease.input(token,emptyList()).rows.last().value().decodeToString())
        lease.pause()
        lease.pause()
        assertEquals(1,closed)
        assertEquals(State.UNAVAILABLE,lease.input(previous,null).state)
        lease.resume()
        lease.record(previous,1,true,0,false)
        assertEquals(1,lease.input(token,emptyList()).rows.size)
        consent.close()
        lease.record(token,1,true,0,false)
        lease.resume()
        assertEquals(2,registered)
        assertEquals(2,closed)
        assertEquals(State.UNAVAILABLE,lease.input(token,null).state)
    }

    @Test fun dialogFocusReturnCannotRevivePausedOrExpiredWindows() {
        var approved = true
        var opened = 0
        var closed = 0
        var token = 0L
        val lease = ForegroundLease({ approved }) {
            token = it
            opened++
            AutoCloseable { closed++ }
        }
        lease.resume(false)
        assertEquals(0,opened)
        repeat(2) { lease.focus(true) }
        assertEquals(1,opened)
        val before = token
        lease.record(before,1,false,7,true)
        lease.focus(false)
        assertFalse(lease.current(before))
        assertEquals(1,closed)
        lease.focus(true)
        lease.record(before,2,true,2,false)
        assertEquals(State.PARTIAL,lease.input(token,emptyList()).state)
        assertEquals(1,lease.input(token,emptyList()).rows.size)
        lease.pause()
        lease.focus(true)
        assertEquals(2,opened)
        lease.resume(false)
        approved = false
        lease.focus(true)
        lease.close()
        lease.focus(true)
        assertEquals(2,opened)
        assertEquals(2,closed)
    }

    @Test fun boundedWindowAndTimeoutReleaseExactlyOnce() {
        var opened = 0
        var closed = 0
        var revoked = 0
        val lease = ForegroundLease({ true }) { opened++; AutoCloseable { closed++ } }
        lease.resume()
        repeat(230) { lease.record(1L,it,false,42,false) }
        val sample = lease.input(1L,listOf(42 to "true,example"))
        assertEquals(State.COMPLETE,sample.state)
        assertEquals(202,sample.rows.size)
        assertEquals("30,false,42,false",sample.rows[2].value().decodeToString())
        assertEquals(State.PARTIAL,lease.input(1L,null).state)
        repeat(2) { lease.expire { revoked++ } }
        lease.close()
        lease.resume()
        assertEquals(1,opened)
        assertEquals(1,closed)
        assertEquals(1,revoked)
        assertEquals(State.UNAVAILABLE,lease.input(1L,null).state)
    }
}
