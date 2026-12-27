package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanTier
import com.detectany.engine.RuntimeFacts
import java.io.File
import org.junit.Test

class PilotRuntimeDeviceTest {
    @Test fun compareThreeCollectorsInOneL2Round() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val trial = RuntimeTrial()
        val scanner = ScanOrchestrator(context, trial::observe) { File("/proc/self/mountinfo").readLines() }
        val db = scanner.signatureSnapshot()
        val report = scanner.scan(ScanTier.L2)
        check(scanner.signatureSnapshot() === db && report.coverage.planValid)
        fun original(id: CollectorId): CollectorResult {
            val row = report.collectorResults.single { it.collector == id }
            check(report.coverage.collectors.single { it.id == id }.status.name == row.status.name)
            return row
        }
        val code = trial.compareCode(trial.encodeCode(), original(CollectorId.C7_CODE_INTEGRITY))
        val behavior = trial.compareBehavior(trial.encodeBehavior(db), original(CollectorId.C8_BEHAVIOR))
        val instrument = trial.compareInstrument(trial.encodeInstrument(), original(CollectorId.C9_INSTRUMENTATION))
        check(code.state == RuntimeFacts.CodeState.LOCATED && code.entries.any { it != RuntimeFacts.Entry.UNAVAILABLE })
        check(!behavior.failed && behavior.comparisons.size == 3)
        check(!instrument.failed && instrument.quality.size == 6)
    }
}
