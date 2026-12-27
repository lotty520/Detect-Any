package com.detectany.app.ui

import android.content.Context
import com.detectany.app.R
import com.detectany.app.ScanOrchestrator
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportModel
import com.detectany.feature.report.ReportPresenter
import com.detectany.feature.report.ScanComparison
import java.io.File

/** Only this adapter turns an engine result into a local report. */
internal class LocalScanner(
    private val scan: (ScanTier) -> DetectionEngine.ScanReport,
    val version: () -> Int,
    val importUpdate: (String) -> String,
) {
    constructor(orchestrator: ScanOrchestrator) : this(
        orchestrator::scan, { orchestrator.signatureDbVersion.intValue }, orchestrator::importSignatureUpdate,
    )

    fun run(tier: ScanTier, previous: LocalReports) = previous.append(scan(tier))
}

/** An immutable report snapshot. History alone cannot authorize an export or comparison. */
internal class LocalReports private constructor(
    private val current: Result?,
    val history: List<ReportModel>,
) {
    constructor() : this(null, emptyList())

    private data class Result(
        val raw: DetectionEngine.ScanReport,
        val model: ReportModel,
        val comparison: ScanComparison?,
    )

    val hasFindings get() = !model?.findings.isNullOrEmpty()
    val raw get() = current?.raw
    val model get() = current?.model
    val comparison get() = current?.comparison

    fun withoutCurrent() = if (current == null) this else LocalReports(null, history)

    fun append(report: DetectionEngine.ScanReport): LocalReports {
        val next = ReportPresenter.present(report)
        val delta = model?.let { ScanComparison.compare(it, next) }
        return LocalReports(Result(report, next, delta), (history + next).takeLast(5))
    }

    /** Export the current report and return a status message. */
    fun exportReport(context: Context): String {
        val report = raw ?: return context.getString(R.string.empty_export)
        return runCatching {
            val json = ReportExporter.export(report, appVersion = com.detectany.app.BuildConfig.VERSION_NAME)
            val dir = context.getExternalFilesDir(null) ?: context.cacheDir
            val out = File(dir, "detectany_report_${System.currentTimeMillis()}.json")
            out.writeText(json)
            out.absolutePath
        }.fold({ context.getString(R.string.exported, it) }, { context.getString(R.string.export_failed) })
    }
}
