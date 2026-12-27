package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanTier
import java.io.File
import org.junit.Test

class PilotMemoryDeviceTest {
    @Test fun compareActualL2SnapshotIncludingSourceReview() {
        lateinit var round: MemoryMapCollector.Observed
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = ScanOrchestrator(context, { source ->
            if (source is MemoryMapCollector) source.observeOnce().also { round = it } else source
        }) { File("/proc/self/mountinfo").readLines() }
        val report = scanner.scan(ScanTier.L2)
        check(report.coverage.planValid)
        val legacy = report.collectorResults.single { it.collector == CollectorId.C6_MEMORY_MAP }
        val facts = MemoryTrial.compare(MemoryTrial.encode(round), legacy)
        check(legacy.status == CollectorResult.Status.OK && facts.mappings > 0 && facts.loaders > 0)
        check(facts.reviewed)
    }
}
