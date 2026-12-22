package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.engine.isAppListEvidence
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Map the engine report directly into UI state without modifying scores or findings.
 */
data class ReportModel(
    val riskTypes: List<RiskTypeHit>,
    val appListEvidence: List<Int>,
    val coverage: ScanCoverage,
    val tier: String,
    val riskScore: Int,
    val conclusive: Boolean,
    val categories: List<String>,
    val frameworkScores: Map<String, Int>,
    val antiDetectPresent: Boolean,
    val findings: List<FindingView>,
    val degradedCollectors: List<String>,
    val elapsedMs: Long,
) {
    val summary: RiskSummary get() = RiskSummary(riskScore, conclusive, coverage.state)
    val emptyState: ScanCoverage.State? get() = coverage.state.takeIf { findings.isEmpty() }

    data class FindingView(
        val ruleId: String,
        val collector: String,
        /** Strong, medium or weak. */
        val confidenceLabel: String,
        val category: String,
        val framework: String?,
        val detail: String,
        /** Redacted observation fields for inspection. */
        val raw: Map<String, String>,
    )
}

object ReportPresenter {

    fun present(report: DetectionEngine.ScanReport): ReportModel {
        val observations = report.findings
        val index = EvidenceIndex.build(observations)
        return ReportModel(
            riskTypes = index.riskTypes,
            appListEvidence = index.appListEvidence,
            coverage = report.coverage,
            tier = report.tier.name,
            riskScore = report.verdict.riskScore,
            conclusive = report.verdict.conclusive,
            categories = report.verdict.categories.map { it.name },
            frameworkScores = report.verdict.frameworkScores,
            antiDetectPresent = report.verdict.antiDetectPresent,
            findings = observations.map { it.toView() },
            degradedCollectors = report.degradedCollectors.map { it.name },
            elapsedMs = report.elapsedMs,
        )
    }

    private fun Finding.toView() = ReportModel.FindingView(
        ruleId = ruleId,
        collector = collector.name,
        confidenceLabel = when (confidence) {
            Confidence.A -> "STRONG"
            Confidence.B -> "MED"
            Confidence.C -> "WEAK"
        },
        category = category.name,
        framework = framework,
        detail = detail,
        raw = raw.mapValues { Redactor.redactValue(ruleId, it.key, it.value) },
    )
}

/**
 * Redact sensitive identifiers, retain existing hashes and bound other values.
 */
object Redactor {
    private val HASH_KEYS = setOf("valueHash")

    fun redactValue(ruleId: String, key: String, value: String): String = when {
        key in HASH_KEYS -> value // Already hashed.
        ruleId.startsWith("prop.") && key == "key" -> value.hashCode().toString()
        value.length > 96 -> value.take(96) + "…"
        else -> value
    }

    /** Replace plain property names in detail text as well as in structured data. */
    fun redactDetail(ruleId: String, detail: String, raw: Map<String, String>): String {
        if (!ruleId.startsWith("prop.")) return detail
        val plainKey = raw["key"] ?: return detail
        return detail.replace(plainKey, "#${plainKey.hashCode()}")
    }
}

/**
 * Export the full redacted evidence set. The caller controls storage and sharing.
 */
object ReportExporter {

    @Serializable
    data class Coverage(val state: String, val planValid: Boolean, val collectors: List<Entry>) {
        @Serializable
        data class Entry(val id: String, val status: String, val reason: String, val paths: Paths? = null)

        @Serializable
        data class Paths(
            val probed: Int, val resolved: Int, val present: Int, val absent: Int,
            val inaccessible: Int, val failed: Int,
        )
    }

    @Serializable
    data class ExportedReport(
        val exportedAtMs: Long,
        val appVersion: String,
        val schemaVersion: Int = 1, // Let readers distinguish report schemas.
        val summary: RiskSummary? = null,
        val riskTypes: List<RiskTypeHit>? = null,
        val appListEvidence: List<Int>? = null,
        val tier: String,
        val riskScore: Int,
        val conclusive: Boolean,
        val categories: List<String>,
        val frameworkScores: Map<String, Int>,
        val evidenceVector: List<String>,
        val findings: List<ExportedFinding>,
        val degradedCollectors: List<String>,
        val elapsedMs: Long,
        val coverage: Coverage? = null, // Older reports without coverage cannot establish completeness.
    ) {
        @Serializable
        data class ExportedFinding(
            val ruleId: String,
            val collector: String,
            val confidence: String,
            val category: String,
            val framework: String?,
            val detail: String,
            val raw: Map<String, String>,
            val source: String? = null,
        )
    }

    fun export(
        report: DetectionEngine.ScanReport,
        appVersion: String = "0.1.0",
        nowMs: Long = System.currentTimeMillis(),
    ): String {
        val findings = report.findings
        val index = EvidenceIndex.build(findings)
        val model = ExportedReport(
            exportedAtMs = nowMs,
            appVersion = appVersion,
            schemaVersion = 3,
            summary = RiskSummary(report.verdict.riskScore, report.verdict.conclusive, report.coverage.state),
            riskTypes = index.riskTypes,
            appListEvidence = index.appListEvidence,
            coverage = report.coverage.run {
                Coverage(state.name, planValid, collectors.map { row ->
                    Coverage.Entry(row.id.name, row.status.name, row.reason.name, row.paths?.run {
                        Coverage.Paths(probed, resolved, present, absent, inaccessible, failed)
                    })
                })
            },
            tier = report.tier.name,
            riskScore = report.verdict.riskScore,
            conclusive = report.verdict.conclusive,
            categories = report.verdict.categories.map { it.name },
            frameworkScores = report.verdict.frameworkScores,
            evidenceVector = report.verdict.evidenceVector,
            findings = findings.map {
                val appList = it.isAppListEvidence
                ExportedReport.ExportedFinding(
                    source = if (appList) "APP_LIST" else "DIRECT",
                    ruleId = it.ruleId,
                    collector = it.collector.name,
                    confidence = it.confidence.name,
                    category = it.category.name,
                    framework = it.framework,
                    detail = if (appList) "Local app list match" else Redactor.redactDetail(it.ruleId, it.detail, it.raw),
                    raw = if (appList) it.raw.filterKeys { key ->
                        key in setOf("pinned", "contentVerified", "accessibility", "kind")
                    } else it.raw.mapValues { v -> Redactor.redactValue(it.ruleId, v.key, v.value) },
                )
            },
            degradedCollectors = report.degradedCollectors.map { it.name },
            elapsedMs = report.elapsedMs,
        )
        return Json { prettyPrint = true }.encodeToString(ExportedReport.serializer(), model)
    }
}
