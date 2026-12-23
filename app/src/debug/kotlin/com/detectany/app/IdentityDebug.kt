package com.detectany.app

import com.detectany.collectors.virtualenv.RuntimeIdentityMonitor
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.EnvironmentGroup
import com.detectany.identity.review

internal object IdentityDebug {
    private var handle: AutoCloseable? = null

    fun install(app: DetectAnyApp) {
        if (BuildConfig.RI_BUILD.isNotEmpty() && handle == null) {
            handle = try {
                RuntimeIdentityMonitor.install(app)
            } catch (_: RuntimeException) {
                null
            } catch (_: LinkageError) {
                null
            }
        }
    }

    fun stop() {
        handle?.close()
        handle = null
    }

    fun card(report: DetectionEngine.ScanReport): EnvironmentGroup? {
        if (handle == null) return null
        val title = BuildConfig.RI_BUILD + " · Facts 1.1 · Rules 3"
        val fields = observations(report, requireCurrent = true)
        val sources = sourceObservations(report)
        val c10 = fields?.mapKeys { if (it.key == "Assessment") "C10 identity" else it.key }
        val failure = report.collectorResults.singleOrNull { it.collector == CollectorId.C10_VIRTUAL_ENV }
            ?.meta?.get("ri.failure")?.takeIf { it in setOf("CAPTURE_FAILED", "TIMEOUT", "ENGINE_FAILED") }
        val stage = report.collectorResults.singleOrNull { it.collector == CollectorId.C10_VIRTUAL_ENV }
            ?.meta?.get("ri.stage")?.takeIf { it in setOf("START", "LOADERS", "MANIFEST", "MODULE", "OWNER",
                "TASK", "UID", "INTERPRET", "PROJECT") }
        val status = when {
            failure == "TIMEOUT" && stage != null -> mapOf("Unavailable" to failure, "Deadline stage" to stage)
            failure != null -> mapOf("Unavailable" to failure)
            else -> emptyMap()
        }
        return EnvironmentGroup("RUNTIME_IDENTITY", title, sources.orEmpty() + (c10 ?: status),
            if (sources?.get("Code source") == "SUSPECTED_DROIDPLUGIN_HOST")
                "Suspected DroidPlugin hosting. The engine and bridge share an installation separate from the SDK. No score change."
            else if (fields == null) "No valid C10 interpretation. Code sources are reported separately."
            else "Collection / recognition / comparison / reason. Shared observations do not prove hosting.")
    }

    fun sourceObservations(report: DetectionEngine.ScanReport): Map<String, String>? {
        if (report.tier == ScanTier.L1 || !report.coverage.planValid) return null
        val id = CollectorId.C6_MEMORY_MAP
        if (report.coverage.collectors.singleOrNull { it.id == id }?.status != ScanCoverage.Status.OK) return null
        val row = report.collectorResults.singleOrNull { it.collector == id } ?: return null
        val gaps = row.findings.count { it.ruleId == "mem.hidden_mapping" }
        return com.detectany.identity.sourceRows(row.meta, gaps)
    }

    fun observations(report: DetectionEngine.ScanReport, requireCurrent: Boolean = false): Map<String, String>? {
        if (report.tier == ScanTier.L1 || !report.coverage.planValid) return null
        val id = CollectorId.C10_VIRTUAL_ENV
        if (report.coverage.collectors.singleOrNull { it.id == id }?.status != ScanCoverage.Status.OK) return null
        val meta = report.collectorResults.singleOrNull { it.collector == id }?.meta ?: return null
        if (requireCurrent && meta["ri.version"] != "1.1") return null
        return review(meta, if (report.tier == ScanTier.L2) 2 else 3)
    }
}
