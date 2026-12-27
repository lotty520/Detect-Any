package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.app.ui.ScanController
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ScanComparison
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Test

/** Run normal scans through the application controller. Keep the export entirely in memory. */
class LocalScanRegressionTest {
    @Test fun quickAndFullKeepLocalHistoryAndExport() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = ScanOrchestrator(context)
        val controller = ScanController(scanner)
        for (tier in listOf(ScanTier.L1, ScanTier.L2)) {
            val done = CountDownLatch(1)
            controller.runScan(tier) { done.countDown() }
            check(done.await(15, TimeUnit.SECONDS))
            val raw = checkNotNull(controller.reports.raw)
            check(raw.tier == tier && raw.coverage.planValid)
            check(raw.collectorResults.map { it.collector }.toSet() == ScanOrchestrator.expectedCollectors(tier))
            val exported = ReportExporter.readRedacted(ReportExporter.export(raw, "fixture", 1L))
            check(exported.schemaVersion == 3 && exported.riskScore == raw.verdict.riskScore)
            check(exported.conclusive == raw.verdict.conclusive && exported.tier == tier.name)
        }
        check(controller.reports.history.map { it.tier } == listOf("L1","L2"))
        check(controller.reports.comparison is ScanComparison.Unavailable)
    }
}
