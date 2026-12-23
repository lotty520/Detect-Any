package com.detectany.collectors.codeintegrity

import android.content.Context
import com.detectany.collectors.memmap.MapsParser
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import java.io.File

/** A separate, unscored pass through the same comparison sites used by C7. */
class IntegrityCoverageCollector(private val context: Context) : Collector {
    override val id = CollectorId.C7_CODE_INTEGRITY

    override fun collect(input: ScanInput): CollectorResult {
        val blocked = CollectorResult(id, CollectorResult.Status.BLOCKED)
        return try {
            val loc = CodeIntegrityCollector.locateOwnLib(context) ?: return blocked
            val maps = MapsParser.parse(File("/proc/self/maps").readLines())
            if (maps.isEmpty()) return blocked
            val c = IntegrityAnalyzer.Coverage()
            val entries = IntegrityAnalyzer.checkPrologues(loc.diskPath, loc.base, c)
            val slots = IntegrityAnalyzer.checkGot(loc.diskPath, loc.base, maps, c)
            val complete = c.hasRelocations && c.slots > 0 && c.slots == c.slotsCompared &&
                c.entriesCompared == c.entryTotal
            val counts = "entries=${c.entriesCompared}/${c.entryTotal} relocations=${c.hasRelocations} " +
                "imports=${c.imports.size}/${c.importTotal} verifiedImports=${c.compared.size} " +
                "slots=${c.slotsCompared}/${c.slots} flags=${entries.size + slots.size}"
            CollectorResult(
                id, if (complete) CollectorResult.Status.OK else CollectorResult.Status.DEGRADED,
                meta = mapOf("counts" to counts),
            )
        } catch (_: java.io.IOException) {
            blocked
        } catch (_: RuntimeException) {
            blocked
        } catch (_: LinkageError) {
            blocked
        }
    }
}
