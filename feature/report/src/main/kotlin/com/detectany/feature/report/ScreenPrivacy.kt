package com.detectany.feature.report

import com.detectany.core.model.Finding
import com.detectany.data.signature.hostingEvidence
import com.detectany.feature.report.ReportExporter.ExportedReport.ExportedFinding
import com.detectany.feature.report.ReportExporter.ExportedReport

/** AVR-NFR-002. Legacy details and raw maps may contain paths, IDs or stable hashes. */
private fun ExportedFinding.withSafeEvidence(): ExportedFinding = when (ruleId) {
    "selfguard.tracer_pid" -> copy(
        framework = null, detail = "A tracer was visible to this process at sampling time.", raw = emptyMap(),
    )
    "selfguard.debugger_attached", "behavior.ptrace_residue" -> copy(
        framework = null, detail = "Historical observation from a retired probe.", raw = emptyMap(),
    )
    "frida.external_mapping" -> copy(
        framework = null, detail = "Executable mapping observed outside the application directory.", raw = emptyMap(),
    )
    "virtual.container.path" -> copy(
        framework = null,
        detail = "Private data directory does not contain the application package name.",
        raw = emptyMap(),
    )
    "virtual.uid_mismatch" -> copy(
        framework = null,
        detail = "Process ownership differs from the package or control group.",
        raw = raw.filter { (key, value) ->
            (key == "pkgMissing" || key == "cgroupMismatch") && (value == "true" || value == "false")
        },
    )
    hostingEvidence.ruleId -> copy(framework = null, detail = hostingEvidence.detail, raw = emptyMap())
    else -> this
}

/** Report-local, first occurrence references. Never put the reverse lookup into a report. */
internal class ScreenPrivacy {
    private val ids = linkedMapOf<String, String>()
    private val components = linkedMapOf<String, String>()
    private val domains = linkedMapOf<String, String>()
    private val publicIds = setOf(
        "screenshare.scrcpy_socket", "screenshare.recording_active", "screenshare.control_pointer",
        "screenshare.virtual_display_posture", "screenshare.virtual_display_observed",
        "screenshare.virtual_display_shell_control", "screenshare.virtual_input", "screenshare.scrcpy_hid",
        "screenshare.adb_session", "screenshare.adb_enabled",
    )
    private val serviceFields = setOf("canRetrieveWindowContent", "canPerformGestures", "canTakeScreenshot", "known")
    private fun safe(key: String, value: String): Boolean = when (key) {
        in serviceFields, "pinned", "contentVerified", "stateVisible" -> value in setOf("true", "false", "unsupported")
        "accessibility" -> value in setOf("ENABLED", "NOT_LISTED", "UNKNOWN", "true", "false")
        "eventTypes" -> value.matches(Regex("0x[0-9a-f]{1,8}"))
        "packageScope" -> value == "all" || value.matches(Regex("""limited \(\d{1,5}\)"""))
        "serviceInfo" -> value == "available" || value == "unknown"
        "count", "calibrationV" -> value.toIntOrNull() in 0..2048 && value.toInt().toString() == value
        "basis" -> value == "SELF_TOOL_NAME"
        else -> false
    }

    private fun isService(id: String) = id.startsWith("automation.known.") || id.startsWith("automation.unknown.")
    private fun id(key: String, app: Boolean = false): String {
        ids[key]?.let { return it }
        val prefix = when {
            key.startsWith("screenshare.remote_desktop.") -> "screenshare.remote_desktop"
            isService(key) -> if (key.startsWith("automation.known.")) "automation.known" else "automation.unknown"
            app -> "app.local"
            key.startsWith("screenshare.") && key !in publicIds -> "screenshare.local"
            else -> return key
        }
        return "$prefix.ref${ids.size + 1}".also { ids[key] = it }
    }

    private fun project(row: ExportedFinding): ExportedFinding {
        val key = row.ruleId
        val app = row.source == "APP_LIST" || row.collector == "C5_APP_FINGERPRINT" ||
            key.startsWith("screenshare.remote_desktop.") ||
            (row.collector == "C1_PATH" && row.raw["path"]?.let {
                it.startsWith("/data/data/") || it.startsWith("/data/user/")
            } == true)
        val service = isService(key)
        if (!app && !service && !key.startsWith("screenshare.")) return row.withSafeEvidence()
        val framework = when {
            app -> null
            row.framework == null -> null
            !service && key in publicIds && row.framework == "scrcpy" -> "scrcpy"
            else -> domains.getOrPut(row.framework) { "local.domain." + (domains.size + 1) }
        }
        val detail = when {
            app -> "Local app list match"
            service -> "Accessibility service enabled. Capabilities describe permission, not activity."
            key == "screenshare.recording_active" && row.confidence == "C" ->
                "An activity of this app's UID was visible in a recording at sampling time (API 35+)."
            key == "screenshare.scrcpy_socket" && row.confidence == "C" -> "Calibrated local transport endpoint observed."
            key == "screenshare.virtual_display_posture" && row.raw["basis"] == "SELF_TOOL_NAME" ->
                "This app's secondary display matches a tool name. Ownership is unknown."
            key == "screenshare.control_pointer" -> "Associated pointer input observed."
            else -> "Historical screen evidence (previous criteria)."
        }
        return row.copy(
            ruleId = id(key, app), framework = framework, detail = detail,
            raw = buildMap {
                putAll(row.raw.filter { (k, v) -> safe(k, v) })
                if (service) row.raw["component"]?.let { component ->
                    put("serviceRef", components.getOrPut(component) { (components.size + 1).toString() })
                }
            },
        )
    }

    fun finding(finding: Finding, app: Boolean): Finding {
        val row = project(ExportedFinding(
            finding.ruleId, finding.collector.name, finding.confidence.name, finding.category.name,
            finding.framework, finding.detail, finding.raw, if (app) "APP_LIST" else "DIRECT",
        ))
        return finding.copy(ruleId = row.ruleId, framework = row.framework, detail = row.detail, raw = row.raw)
    }

    fun vector(values: List<String>) = values.map { id(it) }
    fun scores(values: Map<String, Int>) = values.mapKeys { domains[it.key] ?: it.key }

    fun historical(report: ExportedReport): ExportedReport {
        val appIndices = report.appListEvidence.orEmpty().toSet()
        val rows = report.findings.mapIndexed { index, f ->
            if (f.framework != null && (f.source == "APP_LIST" || f.ruleId.startsWith("screenshare.remote_desktop."))) {
                domains.getOrPut(f.framework) { "local.domain." + (domains.size + 1) }
            }
            project(if (index in appIndices) f.copy(source = "APP_LIST") else f)
        }
        return report.copy(
            findings = rows, evidenceVector = vector(report.evidenceVector),
            frameworkScores = scores(report.frameworkScores),
        )
    }
}
