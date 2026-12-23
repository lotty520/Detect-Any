package com.detectany.app.ui

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.EnvironmentGroup

/** A read-only view of this scan. Never fall back to a previous result or forward arbitrary metadata. */
internal fun containerReview(report: DetectionEngine.ScanReport): EnvironmentGroup? {
    if (report.tier == ScanTier.L1 || !report.coverage.planValid) return null
    val id = CollectorId.C10_VIRTUAL_ENV
    val row = report.coverage.collectors.singleOrNull { it.id == id } ?: return null
    if (row.status != ScanCoverage.Status.OK) return null
    val meta = report.collectorResults.singleOrNull { it.collector == id }?.meta ?: return null
    val fields = linkedMapOf(
        "state" to "Assessment", "required" to "Required observations",
        "uid" to "Package ownership", "group" to "Control group",
        "data" to "Private directory", "apk" to "Primary APK",
        "link" to "Common owner", "legacyUid" to "Existing UID finding",
        "legacyPath" to "Existing path finding",
    )
    val observations = fields.entries.associate { (key, label) ->
        val value = meta["av.$key"] ?: return null
        val allowed = when (key) {
            "state" -> setOf("NORMAL", "SUSPICIOUS", "UNAVAILABLE")
            "required" -> setOf("AVAILABLE", "LIMITED")
            "link" -> setOf("LINKED", "NONE", "CONFLICT")
            "legacyUid", "legacyPath" -> setOf("true", "false")
            else -> setOf("SELF", "OTHER", "UNKNOWN", "INSTALL", "CONFLICT", "MALFORMED", "NOT_APPLICABLE",
                "TRUNCATED", "EMPTY", "UNAVAILABLE", "DENIED", "UNSUPPORTED")
        }
        if (value !in allowed) return null
        label to value
    }
    return EnvironmentGroup(
        "CONTAINER_REVIEW", "Container diagnostics", observations,
        "Debug comparison only. Shared ownership does not identify a specific container. Existing findings retain their original scores.",
    )
}
