package com.detectany.app.ui

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.detectany.app.R
import com.detectany.app.ScanOrchestrator
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.ScanComparison
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportModel
import com.detectany.feature.report.ReportPresenter
import java.io.File

/**
 * Expose one session state so the UI renders the report without rescoring it.
 */
class ScanController internal constructor(
    private val scan: (ScanTier) -> DetectionEngine.ScanReport,
    private val version: () -> Int,
    private val importUpdate: (String) -> String,
) {
    constructor(orchestrator: ScanOrchestrator) : this(
        orchestrator::scan, { orchestrator.signatureDbVersion.intValue }, orchestrator::importSignatureUpdate,
    )

    private data class Result(
        val raw: DetectionEngine.ScanReport,
        val model: ReportModel,
        val comparison: ScanComparison?,
    )

    private data class Session(
        val running: Boolean = false,
        val failed: Boolean = false,
        val current: Result? = null,
        val history: List<ReportModel> = emptyList(),
    )

    private var session by mutableStateOf(Session())
    val scanning get() = session.running
    val failed get() = session.failed
    val rawReport get() = session.current?.raw
    val reportModel get() = session.current?.model
    val lastDelta get() = session.current?.comparison
    val scanHistory get() = session.history
    var statusLine by mutableStateOf<String?>(null)

    @Synchronized
    fun runScan(tier: ScanTier, onDone: () -> Unit = {}) {
        if (scanning) return
        val previous = reportModel
        val history = scanHistory
        session = Session(running = true, history = history)
        statusLine = null
        Thread {
            try {
                val raw = scan(tier)
                val model = ReportPresenter.present(raw)
                val comparison = previous?.let { ScanComparison.compare(it, model) }
                session = Session(current = Result(raw, model, comparison), history = (history + model).takeLast(5))
            } catch (e: Throwable) {
                session = Session(failed = true, history = history)
                android.util.Log.e("SCAN", "scan failed", e)
            } finally {
                onDone()
            }
        }.start()
    }

    /** Export the current report and return a status message. */
    fun exportReport(context: Context): String {
        val raw = rawReport ?: return "No report to export yet (run a scan first)"
        return runCatching {
            val json = ReportExporter.export(raw, appVersion = com.detectany.app.BuildConfig.VERSION_NAME)
            val dir = context.getExternalFilesDir(null) ?: context.cacheDir
            val out = File(dir, "detectany_report_${System.currentTimeMillis()}.json")
            out.writeText(json)
            out.absolutePath
        }.fold({ "Exported: $it" }, { "Export failed: ${it.message}" })
    }

    fun importSignature(jsonText: String) {
        statusLine = importUpdate(jsonText)
    }

    /** Observe the effective version, including applied updates. */
    val signatureDbVersion: Int get() = version()

    fun emptyTitle(default: Int) = when {
        scanning -> R.string.scanning_status
        failed -> R.string.scan_failed
        else -> default
    }

    val hasFindings: Boolean get() = (reportModel?.findings?.size ?: 0) > 0
}

/** Display names for finding categories. */
val categoryLabel: (String) -> String = {
    when (it) {
        "ROOT_KERNEL" -> "Kernel Root"
        "ROOT_USERSPACE" -> "Userspace Root"
        "HOOK" -> "Hook Injection"
        "ZYGISK" -> "Zygisk Injection"
        "ATTESTATION_SPOOF" -> "Attestation Spoofing"
        "REPACKAGED" -> "Repackaged"
        "ANTI_DETECT_PRESENT" -> "Hiding Stack"
        "INSTRUMENTATION" -> "Dynamic Instrumentation"
        "VIRTUAL_ENV" -> "Virtual Environment"
        "EMULATOR" -> "Emulator"
        "NETWORK_MITM" -> "Network & Trust Settings"
        "AUTOMATION" -> "Automation"
        "SPEED_HACK" -> "Speed Hack"
        "GPS_SPOOF" -> "GPS Spoofing"
        "SCREEN_SHARE" -> "Screen Sharing"
        "REMOTE_CONTROL" -> "Remote Control"
        "OVERLAY_INJECTION" -> "Overlay Injection"
        else -> it
    }
}
