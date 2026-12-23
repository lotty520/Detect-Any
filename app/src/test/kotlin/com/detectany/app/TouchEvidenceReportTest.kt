package com.detectany.app

import com.detectany.app.ui.evidenceTitle
import com.detectany.app.ui.evidenceGroups
import com.detectany.app.ui.groupByThreat
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TouchEvidenceReportTest {
    @Test fun componentReferencesPreserveGroupingAndExportWithoutExtraScore() {
        val input = ScanInput(ScanTier.L2, 35, 35, null, null)
        fun service(name: String) = Finding(
            "automation.unknown.example", CollectorId.C11_BEHAVIORAL, Confidence.C,
            Finding.Category.AUTOMATION, null, "Enabled",
            mapOf("component" to "example/example.$name", "canPerformGestures" to "true"),
        )
        val overlay = Finding(
            "overlay.touch_obscured", CollectorId.C12_SCREEN_SHARE, Confidence.C,
            Finding.Category.OVERLAY_INJECTION, null, "Obscured",
            mapOf("directDurationMs" to "25", "partialGestures" to "1"),
        )
        val rules = RulesEngine(BundledRuleSet.ruleSet)
        assertTrue(rules.evaluate(listOf(overlay)).isEmpty())
        val signals = mutableListOf(service("Reader"), overlay)
        val engine = DetectionEngine(listOf(overlay.collector, signals.first().collector).map { source ->
            object : Collector {
                override val id = source
                override fun collect(input: ScanInput) = CollectorResult(
                    id, CollectorResult.Status.OK, signals.filter { it.collector == id },
                )
            }
        }, rules)
        try {
            val first = engine.scan(input)
            signals += service("Pointer")
            val report = engine.scan(input)
            assertEquals(first.verdict.riskScore, report.verdict.riskScore)
            assertFalse(report.verdict.conclusive)
            val model = ReportPresenter.present(report)
            val risks = model.evidenceGroups("WEAK", "R505")
            assertEquals(listOf("R505", "R401"), risks.map { it.key })
            assertEquals(2, risks.last().findings.size)
            assertTrue(model.evidenceGroups("STRONG").isEmpty())
            val groups = groupByThreat(model.findings)
            assertEquals("Touch obscuration", groups.single { it.category == overlay.category }.name)
            val services = groups.single { it.category == Finding.Category.AUTOMATION }.findings
            assertEquals(setOf("Service 1", "Service 2"), services.map { it.evidenceTitle() }.toSet())
            val exported = ReportExporter.export(report)
            for (name in listOf("example/example.Reader", "example/example.Pointer")) {
                assertFalse(name in exported || name in model.toString())
            }
            for (field in listOf("serviceRef", "canPerformGestures",
                "directDurationMs", "partialGestures")) {
                assertTrue(field, exported.contains(field))
            }
        } finally {
            engine.shutdown()
        }
    }
}
