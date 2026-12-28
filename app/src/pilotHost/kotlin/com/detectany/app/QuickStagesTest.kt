package com.detectany.app

import com.detectany.protocol.AndroidQuickV1
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallBackend
import com.detectany.protocol.v1.*
import com.detectany.sdk.LocalRound
import com.detectany.sdk.internal.DeviceProjection
import com.detectany.sdk.internal.Sample
import com.detectany.sdk.internal.properties
import com.google.protobuf.ByteString
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class QuickStagesTest {
    @Test fun parallelStartsAreOffsetsAndPropertySpanIncludesTheRecheck() {
        var us = 0L
        val timer = QuickDispatch { us * 1000 }
        val backend = timer.observe(object : SyscallBackend {
            override fun statSvc(path: String) = StatOutcome.Errno(2)
            override fun statLibc(path: String) = error("unused")
        })
        assertThrows(IllegalStateException::class.java) { timer.joined() }
        us = 3
        backend.statSvc("private")
        us = 5
        timer.property("private") { us = 7; Sample.of(null) }
        backend.statSvc("other")
        us = 13
        timer.property("private") { us = 17; Sample.of("fixture") }
        us = 23
        assertEquals("3,5,12,6", timer.joined())
    }

    @Test fun splitReferenceMatchesLocalFinishAndOnlyReportsTimes() {
        val round = LocalRound(AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS)
        val projection = DeviceProjection(round.grant)
        val path = projection.header(AndroidQuickV1.PATH).setStatus(ExecutionStatus.FAILED)
            .setReason(Reason.READ_FAILURE).setCoverage(ItemCoverage.newBuilder().setPlanned(4)
                .setProgress(Progress.UNKNOWN)).build()
        val blocks = listOf(path) + projection.properties(List(17) { Sample.of("private") },
            emptyMap(), Sample.of("private"), "fixture")
        val request = ByteString.copyFrom(projection.encodeRequest(round.id, blocks))
        QuickStages().use { timer ->
            QuickStages.Phase.values().take(4).forEach { timer.time(it) {} }
            timer.compareFinish(round, request, 123)
            assertTrue(timer.summary().matches(Regex("[0-9]+(,[0-9]+){7}")))
        }
    }

    @Test fun overlappingWorkUsesCallerClockAndCloseDiscardsCounters() {
        var now = 0L
        val timer = QuickStages { now }
        val pool = Executors.newFixedThreadPool(2)
        val ready = CountDownLatch(2)
        try {
            timer.time(QuickStages.Phase.AUTHORIZATION) { now += 1000 }
            timer.time(QuickStages.Phase.GRANT_CHECK) { now += 2000 }
            val results = timer.time(QuickStages.Phase.DISPATCH_READ_PROJECT) {
                val jobs = (1..2).map { i ->
                    pool.submit<String> {
                        var clock = 0L
                        QuickStages { clock }.use { other ->
                            other.time(QuickStages.Phase.AUTHORIZATION) {
                                ready.countDown()
                                check(ready.await(2, TimeUnit.SECONDS))
                                clock += i * 5000L
                                "private"
                            }
                            other.summary()
                        }
                    }
                }
                jobs.map { it.get() }.also { now += 10000 }
            }
            assertEquals(listOf("5,NA,NA,NA,NA,NA,NA,NA", "10,NA,NA,NA,NA,NA,NA,NA"), results)
            assertEquals("1,2,10,NA,NA,NA,NA,NA", timer.summary())
            for (phase in QuickStages.Phase.values().drop(3)) {
                timer.time(phase) { now += (phase.ordinal + 1) * 1000L }
            }
            assertEquals("1,2,10,4,5,6,7,8", timer.summary())
        } finally {
            pool.shutdownNow()
            timer.close()
        }
        assertEquals("NA,NA,NA,NA,NA,NA,NA,NA", timer.summary())
        assertThrows(IllegalStateException::class.java) { timer.time(QuickStages.Phase.AUTHORIZATION) {} }
    }
}
