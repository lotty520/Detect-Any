package com.detectany.app

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.endpoints.EndpointCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import java.io.File
import org.junit.Test

class PilotEndpointDeviceTest {
    @Test fun sameL2RoundIncludesAllFileTargetsAndTableCoverage() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        check(context.applicationInfo.targetSdkVersion == 35)
        val trial = EndpointTrial(Build.VERSION.SDK_INT <= 28)
        val scanner = ScanOrchestrator(context, { source ->
            if (source is EndpointCollector) trial.observe(source) else source
        }) { File("/proc/self/mountinfo").readLines() }
        val db = scanner.signatureSnapshot()
        val report = scanner.scan(ScanTier.L2)
        check(scanner.signatureSnapshot() === db && report.coverage.planValid)
        val legacy = report.collectorResults.single { it.collector == CollectorId.C4_ENDPOINT }
        val result = trial.compare(trial.encode(db), legacy)
        val coverage = report.coverage.collectors.single { it.id == CollectorId.C4_ENDPOINT }
        check(result.reason.name == coverage.reason.name && legacy.status.name == coverage.status.name)
    }
}
