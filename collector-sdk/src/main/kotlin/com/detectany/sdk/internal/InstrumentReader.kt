package com.detectany.sdk.internal

import com.detectany.core.nativeplatform.ProcSelfReads
import com.detectany.core.nativeplatform.views.ProcessViews
import com.detectany.protocol.runtimetrial.InstrumentSample
import com.detectany.protocol.runtimetrial.Quality
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.InstrumentTargets

/** Preserve C9 read order and keep the first usable mapping snapshot local to a single round. */
internal class InstrumentReader(
    private val targets: InstrumentTargets,
    private val endpoint: InstrumentTargets.EndpointReader? = null,
    private val permitted: () -> Boolean = { false },
    private val mappings: () -> List<String> = { ProcSelfReads.readLines("/proc/self/maps") },
    private val threads: () -> List<String> = ProcSelfReads::threadComms,
) : FullCollectorSdk.Reader {
    private val folded = targets.mappings.map { it.lowercase(java.util.Locale.ROOT) }

    // The pinned table is ASCII. Preserve the original Unicode comparison on other input.
    private fun mask(line: String): Int {
        var upper = false
        val ascii = line.all {
            if (it in 'A'..'Z') upper = true
            it.code < 128
        }
        val text = if (ascii && upper) line.lowercase(java.util.Locale.ROOT) else line
        val keys = if (ascii) folded else targets.mappings
        var result = 0
        for (i in keys.indices) {
            if (text.contains(keys[i], ignoreCase = !ascii)) result = result or (1 shl i)
        }
        return result
    }

    override fun read(): FullCollectorSdk.Snapshot {
        val out = InstrumentSample.newBuilder().setVersion(1).setFailed(false)
        var snapshot: List<String>? = null
        fun view(mapping: Boolean): List<String> {
            if (Thread.currentThread().isInterrupted) throw InterruptedException()
            val rows = try {
                if (mapping) snapshot ?: mappings() else threads()
            } catch (_: SecurityException) {
                emptyList()
            } catch (_: java.io.IOException) {
                emptyList()
            }
            require(rows.size <= if (mapping) 16385 else 16384)
            val quality = when {
                rows.none { it.isNotBlank() } -> Quality.QUALITY_UNAVAILABLE
                mapping && rows.sumOf { it.length.toLong() + 1 } > ProcSelfReads.MAX_FILE -> Quality.QUALITY_PARTIAL
                !mapping && rows.any { it.isBlank() } -> Quality.QUALITY_PARTIAL
                else -> Quality.QUALITY_OK
            }
            out.addQuality(quality)
            if (mapping && quality != Quality.QUALITY_UNAVAILABLE) snapshot = rows
            return rows
        }

        var seen = 0
        for (line in view(true)) {
            val mask = mask(line)
            if (mask == 0) continue
            require(out.masksCount < 64)
            out.addMasks(mask)
            seen = seen or mask
        }
        val names = view(false)
        out.threads = bits(names, targets.threads[0], targets.threads[1])
        val coverage = ProcessViews.anonRwxCoverage(view(true))
        require(coverage.regions in 0..16384 && coverage.bytes in 0..Int.MAX_VALUE.toLong())
        out.regions = coverage.regions
        out.bytesTotal = coverage.bytes.toInt()
        var origin = 0
        for (path in ProcessViews.externalExecPaths(view(true))) {
            val shared = targets.mappings.indices.firstOrNull { i ->
                seen and (1 shl i) != 0 && path.contains(targets.mappings[i], ignoreCase = true)
            }
            if (shared == null) {
                origin = 1
                break
            }
            if (origin == 0) origin = shared + 2
        }
        out.external = origin
        out.glib = bits(view(false), "gmain", "gdbus")
        val last = EndpointWindow.observe(endpoint, permitted)
        out.addQuality(last.quality).setTransport(last.transport)
        return FullCollectorSdk.Snapshot(out.build().toByteArray().also { require(it.size <= 512) })
    }

    private fun bits(rows: List<String>, first: String, second: String): Int =
        (if (first in rows) 1 else 0) or (if (second in rows) 2 else 0)
}
