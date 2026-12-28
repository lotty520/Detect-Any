package com.detectany.app

import org.junit.Assert.*
import org.junit.Test

class SdkTimingTest {
    @Test fun cpuIsOptionalAndOnlyCountsTheCurrentCallEvenOnFailure() {
        var cpuNs = 10000L
        var wallNs = 80000L
        val timer = SdkTiming({ cpuNs }, { wallNs })
        val row = timer.measure<Any>(0L) {
            cpuNs += 5000; wallNs += 14000
            error("private")
        }
        assertEquals("EXCEPTION", row.failure)
        assertEquals(5L, row.cpuUs)
        assertEquals(14L, row.elapsedUs)
        assertEquals(94L, row.totalUs)
        assertNull(SdkTiming().measure { true }.cpuUs)
        assertThrows(IllegalStateException::class.java) { timer.measure { cpuNs-- } }
        assertThrows(IllegalStateException::class.java) { SdkTiming(cpu = { -1L }).measure { true } }
        assertThrows(IllegalStateException::class.java) { timer.measure { wallNs-- } }
    }

    @Test fun includesPreparationAndFinishAndChargesInitializationOnce() {
        var now = 0L
        val timing = SdkTiming { now * 1000 }
        val sdk = timing.measure { now += 50; Any() }.value
        for (i in 0..1) {
            val row = timing.measure(if (i == 0) 0L else null) {
                checkNotNull(sdk)
                now += 11
                val start = now
                now += 7
                val collect = now - start
                now += 17
                collect
            }
            assertEquals(7L, row.value!!)
            assertEquals(35L, row.elapsedUs)
            assertEquals(if (i == 0) 85L else 35L, row.totalUs)
        }
    }

    @Test fun failuresAreTimedWithoutMessagesAndInterruptIsPreserved() {
        var now = 0L
        val timer = SdkTiming { now }
        val failed = timer.measure<Any> { now = 22000; error("private") }
        assertEquals(22L, failed.totalUs)
        assertEquals("EXCEPTION", failed.failure)
        assertNull(failed.value)
        assertEquals("REJECTED", timer.measure<Any> { throw SecurityException() }.failure)
        try {
            assertEquals("CANCELLED", timer.measure<Any> { throw InterruptedException() }.failure)
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }
}
