package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import java.io.File
import org.junit.Test

class PilotPlatformDeviceTest {
    @Test fun sameRoundUsesOnlyL2Sources() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val trial = PlatformTrial()
        val scanner = ScanOrchestrator(context, trial::observe) { File("/proc/self/mountinfo").readLines() }
        val db = scanner.signatureSnapshot()
        val timings = ScanOrchestrator.ScanTimings()
        val report = scanner.scan(ScanTier.L2, timings)
        check(report.coverage.planValid && scanner.signatureSnapshot() === db)
        check(report.collectorResults.none { it.collector == CollectorId.C13_ATTESTATION })
        val guard = checkNotNull(timings.inspection)
        check(guard.traceReadable == report.traceReadable)
        trial.compare(report.collectorResults, guard, report.extraFindings)
    }
}
