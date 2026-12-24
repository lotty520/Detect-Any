package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.engine.isAppListEvidence
import com.detectany.core.model.Confidence
import com.detectany.core.model.CollectorId
import com.detectany.core.model.DebugEnvironment
import com.detectany.core.model.Finding
import com.detectany.core.model.UserEnvironment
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
    val debugEnvironment: DebugEnvironment? = null,
    val userEnvironment: UserEnvironment? = null,
    val screenCoverage: ScreenCoverage? = null,
    val rootCorrelation: RootCorrelation? = null,
    val traceReadable: Boolean? = null,
    val endpointScope: String? = null,
) {
    val summary: RiskSummary get() = RiskSummary(riskScore, conclusive, coverage.state)
    val emptyState: ScanCoverage.State? get() = coverage.state.takeIf { findings.isEmpty() }
    val debugGroup = debugEnvironment?.let { EnvironmentGroup.debugging(it) }
    val userGroup = userEnvironment?.let { EnvironmentGroup.users(it) }
    val environmentGroups = listOfNotNull(debugGroup, userGroup)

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

/** Informational readings have no severity and never occupy a finding index. */
data class EnvironmentGroup(
    val code: String,
    val name: String,
    val evidence: Map<String, String>,
    val note: String,
) {
    companion object {
        private fun Boolean?.display() = when (this) {
            true -> "Yes"
            false -> "No"
            null -> "Unknown"
        }

        fun debugging(state: DebugEnvironment) = with(state) {
            EnvironmentGroup(
                "DEBUG_ENVIRONMENT", "Development & debugging",
                linkedMapOf(
                    "Developer options" to developerModeEnabled.display(),
                    "USB debugging" to usbDebuggingEnabled.display(),
                    "Wireless debugging" to wirelessDebuggingEnabled.display(),
                    "Power source" to powerSource.name,
                    "ADB connected" to adbConnected.display(),
                    "Current ADB host authorized" to adbAuthorized.display(),
                    "App debuggable" to appDebuggable.display(),
                    "Managed debugger attached" to debuggerAttached.display(),
                ),
                "Unknown means the app could not verify the state. Power source and debugging settings cannot confirm an ADB connection or host authorization.",
            )
        }

        private fun UserEnvironment.Type.label() = when (this) {
            UserEnvironment.Type.SYSTEM -> "System user"
            UserEnvironment.Type.SECONDARY -> "Secondary user"
            UserEnvironment.Type.GUEST -> "Guest"
            UserEnvironment.Type.FULL_USER -> "Other full user"
            UserEnvironment.Type.WORK -> "Work profile"
            UserEnvironment.Type.PRIVATE -> "Private profile"
            UserEnvironment.Type.CLONE -> "Clone profile"
            UserEnvironment.Type.OTHER_PROFILE -> "Unspecified profile"
            UserEnvironment.Type.UNKNOWN -> "Unknown"
        }

        fun users(state: UserEnvironment) = with(state) {
            val otherCopies = (otherInstalls ?: 0) > 0
            val breakdown = installsByType?.let { counts ->
                UserEnvironment.Type.entries.mapNotNull { kind ->
                    counts[kind]?.let { count -> "${kind.label()} × $count" }
                }.joinToString("\n")
            }
            EnvironmentGroup(
                if (otherCopies) "R307" else "USER_ENVIRONMENT",
                if (otherCopies) "R307 · Users & profiles" else "Users & profiles",
                linkedMapOf(
                    "Current user type" to type.label(),
                    "Visible app installs including self" to (visibleInstalls?.toString() ?: "Unknown"),
                    "Installs by user type" to (breakdown ?: "Unknown"),
                    "System user" to system.display(),
                    "In a profile" to profile.display(),
                    "Work profile" to managed.display(),
                    "Visible users including self" to (visibleUsers?.toString() ?: "Unknown"),
                    "Other profiles with this app" to (otherInstalls?.toString() ?: "Unknown"),
                    "Of those, work profiles" to (workInstalls?.toString() ?: "Unknown"),
                    "Classification basis" to when (basis) {
                        UserEnvironment.Basis.USER_TYPE -> "Android user type"
                        UserEnvironment.Basis.USER_FLAGS -> "Android user flags"
                        UserEnvironment.Basis.CONFLICT -> "Conflicting signals"
                        UserEnvironment.Basis.UNKNOWN -> "Unknown"
                    },
                ).apply { if (legacyHint) put("Legacy OEM hint", "Inconclusive") },
                "The breakdown includes this installation. Android may hide other users or withhold their type. Installation does not establish concurrent use.",
            )
        }
    }
}

object ReportPresenter {

    fun present(report: DetectionEngine.ScanReport): ReportModel {
        val observations = report.findings
        val index = EvidenceIndex.build(observations)
        val privacy = ScreenPrivacy()
        val projected = observations.map { privacy.finding(it, it.isAppListEvidence) }
        fun observed(id: CollectorId) = report.collectorResults.singleOrNull { it.collector == id }?.takeIf {
            report.coverage.collectors.any { row ->
                row.id == id && (row.status == ScanCoverage.Status.OK || row.status == ScanCoverage.Status.DEGRADED)
            }
        }
        return ReportModel(
            screenCoverage = ScreenCoverage.from(report),
            traceReadable = report.traceReadable,
            endpointScope = observed(CollectorId.C9_INSTRUMENTATION)?.meta?.get("endpointRead"),
            rootCorrelation = RootPolicy.production.evaluate(report),
            debugEnvironment = observed(CollectorId.C12_SCREEN_SHARE)?.let(DebugEnvironment::from),
            userEnvironment = observed(CollectorId.C10_VIRTUAL_ENV)?.let(UserEnvironment::from),
            riskTypes = index.riskTypes,
            appListEvidence = index.appListEvidence,
            coverage = report.coverage,
            tier = report.tier.name,
            riskScore = report.verdict.riskScore,
            conclusive = report.verdict.conclusive,
            categories = report.verdict.categories.map { it.name },
            frameworkScores = privacy.scores(report.verdict.frameworkScores),
            antiDetectPresent = report.verdict.antiDetectPresent,
            findings = projected.map { it.toView() },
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
        // The original property detail can contain both the cleartext key and its value.
        detail = if (ruleId.startsWith("prop.") && "valueHash" in raw && "key" in raw) {
            "Property hit #${raw.getValue("key").hashCode()}=#${raw.getValue("valueHash")}"
        } else Redactor.redactDetail(ruleId, detail, raw),
        raw = raw.mapValues { Redactor.redactValue(ruleId, it.key, it.value) },
    )
}

/** Redact sensitive identifiers, retain existing hashes and bound other values. */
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

    /** Decode old exports without recomputing their verdict or using today's rule mappings. */
    fun readRedacted(json: String): ExportedReport =
        ScreenPrivacy().historical(Json.decodeFromString(ExportedReport.serializer(), json))

    fun export(
        report: DetectionEngine.ScanReport,
        appVersion: String = "0.1.0",
        nowMs: Long = System.currentTimeMillis(),
    ): String {
        val findings = report.findings
        val index = EvidenceIndex.build(findings)
        val privacy = ScreenPrivacy()
        val projected = findings.map { privacy.finding(it, it.isAppListEvidence) }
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
            frameworkScores = privacy.scores(report.verdict.frameworkScores),
            evidenceVector = privacy.vector(report.verdict.evidenceVector),
            findings = projected.mapIndexed { position, it ->
                val appList = findings[position].isAppListEvidence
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
