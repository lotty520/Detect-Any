package com.detectany.app

import com.detectany.collector.QuickCpu
import com.detectany.collector.QuickCpu.Stage
import com.detectany.collector.Round
import com.detectany.protocol.AndroidQuickV1
import com.detectany.sdk.internal.Sample
import java.util.concurrent.Executors
import org.junit.Assert.*
import org.junit.Test

class PilotCpuTest {
    @Test fun workerClocksDoNotShareAnOriginOrAddOverlappingTime() {
        var wall = 0L
        val cpu = ThreadLocal.withInitial { 0L }
        val timer = QuickCpu({ cpu.get() }, { wall })
        val pool = Executors.newFixedThreadPool(2)
        try {
            for (stage in listOf(Stage.AUTH, Stage.GRANT, Stage.NATIVE, Stage.PREPARE, Stage.ENCODE, Stage.FINISH)) {
                timer.time(stage) { wall += 1000 }
            }
            timer.time(Stage.RUN) {
                pool.submit {
                    cpu.set(500000)
                    wall += 2000
                    timer.time(Stage.PATH) { cpu.set(503000); wall += 6000 }
                }.get()
                pool.submit {
                    cpu.set(9000)
                    timer.time(Stage.PROPERTY) {
                        timer.read("private") { cpu.set(13000); wall += 5000; Sample.of("private") }
                        wall += 3000
                        cpu.set(14000)
                    }
                }.get()
                wall += 1000
                cpu.set(2000)
            }
            assertEquals("1,0,1,0,1,0,1,0,17,2,1,0,1,0,6,3,8,5,5,4,3,1,2,8,1", timer.summary())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test fun rejectsInvalidClocksAndIncompleteSamples() {
        var ns = 1000L
        val timer = QuickCpu({ ns }, { 1000L })
        assertThrows(IllegalStateException::class.java) { timer.time(Stage.GRANT) { ns-- } }
        assertThrows(IllegalStateException::class.java) { timer.summary() }
        assertThrows(IllegalStateException::class.java) { QuickCpu({ -1L }).time(Stage.RUN) {} }
    }

    @Test fun rejectsUnexpectedWorkerIdentity() {
        val slot = Round.Slot.blocks(listOf(AndroidQuickV1.ITEMS.last()), Round.Lane.IO, 4096, emptySet()) {
            error("must not run")
        }
        assertThrows(IllegalStateException::class.java) { QuickCpu({ 0L }).timed(slot) }
    }
}
