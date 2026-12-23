package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorId.C12_SCREEN_SHARE

/** Local display only. Never serialize raw collector metadata. */
data class ScreenCoverage(
    val sections: Map<String, Map<String, String>>,
    val limited: Boolean,
    val recordingNote: String? = null,
) {
    val group = EnvironmentGroup(
        "SCREEN_CONTEXT", "Screen and input observations",
        sections.values.fold(linkedMapOf<String, String>()) { rows, section -> rows.apply { putAll(section) } },
        "These readings describe the last scan. Missing samples cannot exclude sharing or control.",
    )

    companion object {
        const val RECORDING = "Screen recording"
        private val labels = mapOf(
            "VISIBLE" to "Visible to Android", "NOT_VISIBLE" to "Not reported visible",
            "UNKNOWN" to "Unknown", "UNSUPPORTED" to "Unsupported", "UNAVAILABLE" to "Unavailable",
            "INSUFFICIENT" to "Insufficient samples", "TRUNCATED" to "Truncated",
            "DEFAULT" to "Default", "AVAILABLE" to "Default selected, other routes available",
            "REMOTE" to "Remote video route selected", "SELECTED" to "Non-default video route selected",
            "SELF" to "Current display", "OTHER" to "Other display", "NONE" to "None observed",
            "SECONDARY" to "Secondary", "PRESENT" to "Matching device present",
            "CANDIDATE" to "Unverified pointer input", "COMPLETE" to "Checked",
        )
        private val limits = setOf("UNKNOWN", "UNSUPPORTED", "UNAVAILABLE", "INSUFFICIENT", "TRUNCATED")

        fun from(report: DetectionEngine.ScanReport): ScreenCoverage {
            val row = report.coverage.collectors.singleOrNull { it.id == C12_SCREEN_SHARE }
            val status = if (row == null) "Not run" else if (row.status !in setOf(
                    ScanCoverage.Status.OK, ScanCoverage.Status.DEGRADED,
                )) "Blocked" else null
            val meta = if (status == null) report.collectorResults.singleOrNull {
                it.collector == C12_SCREEN_SHARE
            }?.meta.orEmpty() else emptyMap()
            var limited = status == "Blocked"
            fun state(key: String): String {
                if (status != null) return status
                val code = meta["screen.$key"]
                if (code in limits || code !in labels) limited = true
                return labels[code] ?: "Unknown"
            }
            fun count(key: String, max: Int) = meta["screen.$key"]?.toIntOrNull()?.takeIf { it in 0..max }
            val displays = count("displays", 32)
            val endpoints = count("endpoints", 2048)
            val sections = linkedMapOf(
                RECORDING to mapOf("Recording visibility" to state("recording")),
                "Video output" to linkedMapOf(
                    "Video route" to state("route"),
                    "Presentation display" to state("association"),
                ),
                "Display environment" to linkedMapOf(
                    "Secondary displays" to (displays?.toString() ?: state("display")),
                    "App location" to state("location"),
                ),
                "Control indicators" to linkedMapOf(
                    "Transport endpoints" to (endpoints?.toString() ?: state("endpoint")),
                    "Input devices" to state("input"),
                    "Pointer association" to state("pointer"),
                ),
            )
            val note = when (meta["screen.recording"]) {
                "NOT_VISIBLE" -> "Android did not report this app in a recording. Other mirroring methods can still share its screen."
                "VISIBLE" -> "Android reported a screen from this app’s UID in a recording. This does not identify the recorder or confirm remote control."
                else -> null
            }
            return ScreenCoverage(sections, limited, note)
        }
    }
}
