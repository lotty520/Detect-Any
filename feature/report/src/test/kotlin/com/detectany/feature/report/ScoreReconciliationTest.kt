package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.CollectorResult.Status
import com.detectany.core.model.Confidence.*
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlinx.serialization.json.Json
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** SC-FR-003: Compare display and export from a single report. */
class ScoreReconciliationTest {
    private val guard = Finding("selfguard.repackaged_signature", C7_CODE_INTEGRITY, A, REPACKAGED, null, "test")

    private fun scan(
        findings: List<Finding> = emptyList(),
        extra: List<Finding> = emptyList(),
        status: Status = Status.OK,
        timeout: Boolean = false,
    ): DetectionEngine.ScanReport {
        val release = CountDownLatch(1)
        val probes = listOf(C5_APP_FINGERPRINT, C7_CODE_INTEGRITY, C6_MEMORY_MAP).map { key ->
            object : Collector {
                override val id = key
                override fun collect(input: ScanInput): CollectorResult {
                    if (timeout && id == C6_MEMORY_MAP) release.await(5, TimeUnit.SECONDS)
                    return CollectorResult(id, if (id == C6_MEMORY_MAP) status else Status.OK,
                        findings.filter { it.collector == id })
                }
            }
        }
        val engine = DetectionEngine(probes, RulesEngine(BundledRuleSet.ruleSet),
            collectorTimeoutMs = if (timeout) 500 else 0)
        return try {
            engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null), extraFindings = extra)
        } finally {
            release.countDown()
            engine.shutdown()
        }
    }

    @Test fun rootEligibilityCannotChangeTheScoreOrExport() {
        val property = Finding("prop.magisk_version", C3_PROPERTY, B, ROOT_USERSPACE, "magisk", "",
            mapOf("key" to "ro.magisk.version"))
        val collector = object : Collector {
            override val id = C3_PROPERTY
            override fun collect(input: ScanInput) = CollectorResult(id, Status.OK, listOf(property))
        }
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        val before = try { engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null), extraFindings = listOf(guard)) }
            finally { engine.shutdown() }
        val row = before.collectorResults.single()
        val after = before.copy(collectorResults = listOf(row.copy(meta = row.meta + ("root.0" to property.ruleId))))
        val original = ReportPresenter.present(before)
        val correlated = ReportPresenter.present(after)
        assertEquals("ro.magisk.version".hashCode().toString(), correlated.findings.first().raw["key"])
        assertNull(original.rootCorrelation)
        assertTrue(correlated.conclusive)
        assertEquals(RootCorrelation.Level.SUSPECTED, correlated.rootCorrelation?.level)
        assertEquals(original, correlated.copy(rootCorrelation = null))
        assertEquals(ReportExporter.export(before, nowMs = 42), ReportExporter.export(after, nowMs = 42))
    }

    private fun reconcile(report: DetectionEngine.ScanReport): ReportModel {
        val v = report.verdict
        val ui = ReportPresenter.present(report)
        val json = ReportExporter.export(report, appVersion = "fixture", nowMs = 42)
        val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
        assertEquals(3, out.schemaVersion)
        assertEquals(ui.summary, out.summary)
        assertEquals(ui.riskTypes, out.riskTypes)
        assertEquals(ui.appListEvidence, out.appListEvidence)
        assertEquals(ui.findings.indices.toList(), (ui.riskTypes.flatMap { it.evidenceIndices } + ui.appListEvidence).sorted())
        assertEquals("fixture", out.appVersion)
        assertEquals(42L, out.exportedAtMs)
        assertEquals(report.tier.name, ui.tier)
        assertEquals(ui.tier, out.tier)
        assertEquals(report.elapsedMs, ui.elapsedMs)
        assertEquals(ui.elapsedMs, out.elapsedMs)
        assertEquals(v.riskScore, ui.riskScore)
        assertEquals(ui.riskScore, out.riskScore)
        assertEquals(v.conclusive, ui.conclusive)
        assertEquals(ui.conclusive, out.conclusive)
        assertEquals(v.categories.map { it.name }, ui.categories)
        assertEquals(ui.categories, out.categories)
        assertEquals(v.antiDetectPresent, ui.antiDetectPresent)
        assertEquals(v.frameworkScores, ui.frameworkScores)
        assertEquals(ui.frameworkScores, out.frameworkScores)
        assertEquals(report.degradedCollectors.map { it.name }, ui.degradedCollectors)
        assertEquals(ui.degradedCollectors, out.degradedCollectors)
        val coverage = report.coverage
        assertEquals(coverage, ui.coverage)
        assertEquals(ReportExporter.Coverage(coverage.state.name, coverage.planValid, coverage.collectors.map {
            ReportExporter.Coverage.Entry(it.id.name, it.status.name, it.reason.name)
        }), out.coverage)

        val all = report.collectorResults.flatMap { it.findings } + report.extraFindings
        assertEquals(all.map { it.ruleId }.distinct(), v.evidenceVector)
        val projected = all.map {
            if (it.collector == C5_APP_FINGERPRINT) {
                val ref = all.filter { row -> row.collector == C5_APP_FINGERPRINT }.map { row -> row.ruleId }.distinct().indexOf(it.ruleId) + 1
                it.copy(ruleId = "app.local.ref$ref", framework = null, detail = "Local app list match")
            } else it
        }
        assertEquals(projected.map { it.ruleId }.distinct(), out.evidenceVector)
        val labels = mapOf(A to "STRONG", B to "MED", C to "WEAK")
        // Fixtures use nonsensitive fixed text and empty raw observations.
        assertEquals(projected.map {
            ReportModel.FindingView(it.ruleId, it.collector.name, labels.getValue(it.confidence),
                it.category.name, it.framework, it.detail, it.raw)
        }, ui.findings)
        assertEquals(projected.map {
            val app = it.collector == C5_APP_FINGERPRINT
            ReportExporter.ExportedReport.ExportedFinding(it.ruleId, it.collector.name, it.confidence.name,
                it.category.name, it.framework, if (app) "Local app list match" else it.detail, it.raw,
                if (app) "APP_LIST" else "DIRECT")
        }, out.findings)
        return ui
    }

    @Test fun pathCoverageExportsOnlyCountsAndCarriesNoRisk() {
        val counts = PathCoverage(0, 17, 16, 0)
        val probe = object : Collector {
            override val id = C1_PATH
            override fun collect(input: ScanInput) = CollectorResult(
                id, counts.status, meta = counts.toMeta() + ("private" to "/private/marker"),
            )
        }
        val engine = DetectionEngine(listOf(probe), RulesEngine(BundledRuleSet.ruleSet))
        val report = try {
            engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
        } finally {
            engine.shutdown()
        }
        val ui = ReportPresenter.present(report)
        assertEquals(0, ui.riskScore)
        assertEquals(ScanCoverage.State.LIMITED, ui.emptyState)
        assertEquals(counts, ui.coverage.collectors.single().paths)
        val json = ReportExporter.export(report)
        assertTrue("/private/marker" !in json)
        val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
        assertEquals(ReportExporter.Coverage.Paths(33, 17, 0, 17, 16, 0), out.coverage!!.collectors.single().paths)
        val legacy = """{"id":"C1_PATH","status":"OK","reason":"NONE"}"""
        assertNull(Json.decodeFromString(ReportExporter.Coverage.Entry.serializer(), legacy).paths)
    }

    @Test fun timeoutPreservesIndependentGuardAndSuppressesDelta() {
        val full = scan(extra = listOf(guard))
        val partial = scan(extra = listOf(guard), timeout = true)
        assertEquals(ScanCoverage.State.COMPLETE, full.coverage.state)
        assertEquals(ScanCoverage.State.INCOMPLETE, partial.coverage.state)
        assertEquals(ScanCoverage.Reason.TIMEOUT, partial.coverage.collectors.single { it.id == C6_MEMORY_MAP }.reason)
        assertEquals(full.verdict, partial.verdict)
        assertEquals(mapOf("REPACKAGED" to 58), partial.verdict.frameworkScores)
        assertEquals(50, partial.verdict.riskScore)
        assertTrue(partial.verdict.conclusive)
        val before = reconcile(full)
        val after = reconcile(partial)
        assertEquals(listOf(guard.ruleId), after.findings.map { it.ruleId })
        assertNull(after.emptyState)
        assertEquals<ScanComparison>(ScanComparison.Unavailable.PARTIAL_SCAN, ScanComparison.compare(before, after))
    }

    @Test fun allObservationsSurviveDistinctEvidenceVector() {
        val manager = Finding("app.magisk", C5_APP_FINGERPRINT, B, ROOT_USERSPACE, "magisk", "test")
        val weak = Finding("app.hma", C5_APP_FINGERPRINT, C, ANTI_DETECT_PRESENT, "hma", "test")
        val ui = reconcile(scan(listOf(manager, manager, weak), listOf(guard)))
        assertEquals(4, ui.findings.size)
        assertEquals(false, ui.antiDetectPresent)
        assertNull(ui.frameworkScores["magisk"])
        assertEquals(listOf(0, 1, 2), ui.appListEvidence)
        assertEquals(listOf(RiskTypeHit("R205", "App integrity mismatch", listOf(3))), ui.riskTypes)
    }

    @Test fun emptyScansKeepTheirOwnCoverage() {
        for ((status, state) in listOf(
            Status.OK to ScanCoverage.State.COMPLETE,
            Status.DEGRADED to ScanCoverage.State.LIMITED,
            Status.BLOCKED to ScanCoverage.State.INCOMPLETE,
        )) {
            val ui = reconcile(scan(status = status))
            assertEquals(state, ui.emptyState)
            assertEquals(0, ui.riskScore)
            assertEquals(false, ui.conclusive)
            assertTrue(ui.categories.isEmpty() && ui.findings.isEmpty() && ui.frameworkScores.isEmpty())
        }
    }
}
