package com.detectany.sdk.internal

import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.protocol.apptrial.AppRelation
import com.detectany.protocol.apptrial.AppSample
import com.detectany.protocol.apptrial.AppState
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.LocalAppTargets
import java.io.IOException

/** The ordered relation vector is sensitive and must stay in local comparison memory. */
internal class AppReader(
    private val table: LocalAppTargets,
    private val query: (String, Boolean) -> AppViews.Visible?,
    private val content: (String, List<String>, AppViews.Budget) -> Set<String> = AppViews::scan,
) : FullCollectorSdk.ConfiguredReader {
    override val configuration get() = table.configuration

    override fun read(): FullCollectorSdk.Snapshot {
        val out = AppSample.newBuilder().setVersion(1)
            .setState(if (table.rows.isEmpty()) AppState.UNCONFIGURED else AppState.COMPLETE)
        val budget = AppViews.Budget(128L * 1024 * 1024)
        for (target in table.rows) {
            val hit = target.names.firstNotNullOfOrNull { name ->
                if (Thread.currentThread().isInterrupted) throw InterruptedException()
                query(name, target.pins.isNotEmpty())
            }
            out.addRelations(when {
                hit == null -> AppRelation.NOT_OBSERVED
                target.pins.isNotEmpty() -> when {
                    hit.cert == null -> AppRelation.PIN_UNAVAILABLE
                    target.pins.any { it.equals(hit.cert, ignoreCase = true) } -> AppRelation.PIN_EQUAL
                    else -> AppRelation.PIN_DIFFERENT
                }
                target.markers.isEmpty() -> AppRelation.VISIBLE
                confirmed(hit.path, target.markers, budget) -> AppRelation.CONTENT_PRESENT
                else -> AppRelation.CONTENT_UNCONFIRMED
            })
        }
        return FullCollectorSdk.Snapshot(out.build().toByteArray().also { require(it.size <= 144) })
    }

    private fun confirmed(path: String?, markers: List<String>, budget: AppViews.Budget): Boolean {
        if (path == null) return false
        return try {
            val present = content(path, markers, budget)
            markers.any { it in present }
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
