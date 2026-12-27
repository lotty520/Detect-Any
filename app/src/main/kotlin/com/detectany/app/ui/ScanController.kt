package com.detectany.app.ui

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.detectany.app.R
import com.detectany.app.ScanOrchestrator
import com.detectany.core.model.ScanTier

/** Collection metadata only. It cannot supply a report, risk verdict or export. */
internal data class CollectionReceipt(val payloads: Int, val planned: Int, val bytes: Int, val collectUs: Long)

class ScanController internal constructor(
    private val local: LocalScanner,
    collections: Map<ScanTier, () -> CollectionReceipt?> = emptyMap(),
) {
    constructor(orchestrator: ScanOrchestrator) : this(LocalScanner(orchestrator))

    private val routes = collections.toMap()

    private data class Session(
        val running: Boolean = false,
        val failed: Boolean = false,
        val reports: LocalReports = LocalReports(),
        val tier: ScanTier? = null,
        val receipt: CollectionReceipt? = null,
    )

    private var session by mutableStateOf(Session())
    val scanning get() = session.running
    internal val receipt get() = session.receipt
    internal val resultTier get() = session.tier
    internal val reports get() = session.reports
    internal fun collectionOnly(tier: ScanTier) = tier in routes
    val failed get() = session.failed
    var statusLine by mutableStateOf<String?>(null)

    @Synchronized
    fun runScan(tier: ScanTier, onDone: () -> Unit = {}) {
        if (scanning) return
        val previous = reports
        val cleared = previous.withoutCurrent()
        val collect = routes[tier]
        session = Session(running = true, tier = tier, reports = cleared)
        statusLine = null
        Thread {
            try {
                session = if (collect == null) {
                    Session(tier = tier, reports = local.run(tier, previous))
                } else {
                    val receipt = collect()
                    Session(tier = tier, failed = receipt == null, receipt = receipt, reports = cleared)
                }
            } catch (e: Throwable) {
                session = Session(tier = tier, failed = true, reports = cleared)
                android.util.Log.e("SCAN", "scan failed")
            } finally {
                onDone()
            }
        }.start()
    }

    fun exportReport(context: Context) = reports.exportReport(context)

    fun importSignature(context: Context, jsonText: String) {
        val message = local.importUpdate(jsonText)
        statusLine = when {
            message.startsWith("Import rejected: ") ->
                context.getString(R.string.import_rejected, message.substringAfter(": "))
            message.startsWith("Signatures updated to v") -> context.getString(R.string.import_success, signatureDbVersion)
            else -> message
        }
    }

    /** Observe the effective version, including applied updates. */
    val signatureDbVersion: Int get() = local.version()

    val hasFindings: Boolean get() = reports.hasFindings
}
