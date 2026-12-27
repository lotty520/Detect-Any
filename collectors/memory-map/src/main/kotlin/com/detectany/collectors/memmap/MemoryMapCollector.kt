package com.detectany.collectors.memmap

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.hostingEvidence
import java.util.concurrent.atomic.AtomicBoolean

/**
 * C6 compares memory maps, file descriptors and loader observations.
 */
class MemoryMapCollector(
    private val mapsReader: (() -> List<String>)? = null,
    private val smapsReader: () -> List<String> = { java.io.File("/proc/self/smaps").readLines() },
    private val fdNames: () -> List<String> = { ProbeJni.fdNames().toList() },
    private val solist: () -> List<String> = { ProbeJni.solist().toList() },
    private val rwxProbe: () -> Int = { ProbeJni.rwxSelfProbe() },
    private val installation: (() -> Pair<String?, Array<String>?>)? = null,
) : Collector {

    override val id: CollectorId = CollectorId.C6_MEMORY_MAP

    fun observeOnce() = Observed()

    inner class Observed internal constructor() : Collector {
        override val id = this@MemoryMapCollector.id
        private val started = AtomicBoolean()
        @Volatile var observation: MemoryObservation? = null
            private set

        override fun collect(input: ScanInput): CollectorResult {
            if (!started.compareAndSet(false, true)) return CollectorResult(id, CollectorResult.Status.BLOCKED)
            val capture = if (input.tier == ScanTier.L2) MemoryCapture() else null
            val result = collectRound(input, capture)
            observation = capture?.completed
            return result
        }
    }

    override fun collect(input: ScanInput): CollectorResult = collectRound(input, null)

    private fun collectRound(input: ScanInput, capture: MemoryCapture?): CollectorResult = try {
        // Capture the loader list before maps. Libraries loaded between reads can then appear only
        // in maps, avoiding false missing-library findings.
        val session = CodeSourceSession.token(input.tier)
        val solistSnapshot = solist()
        val maps = mapsReader?.let { MapsParser.checked(it()) }
            ?: MapsParser.parseSnapshot(java.io.File("/proc/self/maps").readBytes())
        // Parse the larger smaps input only when required.
        val mapsSuspicious = maps.any { m ->
            val p = m.path ?: return@any false
            p.contains("memfd:") || p.contains("lspd") || p.contains("zygisk") ||
                p.contains("riru") || p.contains("XposedBridge") || p.contains("edxp")
        }
        val smaps = if (mapsSuspicious) MapsParser.parseSmapsPrivateDirty(smapsReader()) else emptyMap()
        val visibility = rwxProbe()
        val findings = MemoryMapAnalyzer.analyzeRound(maps, smaps, fdNames(), solistSnapshot, visibility, capture)
        val review = if (visibility >= 0 && input.tier != ScanTier.L1 && installation != null)
            reviewSources(installation, maps, solistSnapshot, findings, capture) else null
        val execAnon = maps.count { it.executable && it.path == null }
        capture?.finish(visibility, maps.size, execAnon, mapsSuspicious, solistSnapshot.size)
        CollectorResult(
            collector = id,
            status = if (visibility < 0) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK,
            findings = if (review?.suspectedHosting == true) findings + hostingEvidence else findings,
            meta = mapOf(
                "rwxVisibility" to visibility.toString(),
                "mappings" to maps.size.toString(),
                "execAnon" to execAnon.toString(),
            ) + CodeSourceSession.inspect(session, review),
        )
    } catch (e: Throwable) {
        capture?.failed()
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }
}

typealias MapEntry = com.detectany.core.nativeplatform.views.MapEntry
typealias MapsParser = com.detectany.core.nativeplatform.views.MapsParser

/** Analyze snapshots without Android dependencies. */
object MemoryMapAnalyzer {
    private val knownFragments = listOf("lspd", "riru", "XposedBridge.jar", "libzygisk", "edxp")

    fun analyze(
        maps: List<MapEntry>,
        privateDirty: Map<Long, Long>,
        fdNames: List<String>,
        solist: List<String>,
        rwxProbeResult: Int,
    ): List<Finding> = analyzeRound(maps, privateDirty, fdNames, solist, rwxProbeResult, null)

    internal fun analyzeRound(
        maps: List<MapEntry>, privateDirty: Map<Long, Long>, fdNames: List<String>,
        solist: List<String>, rwxProbeResult: Int, capture: MemoryCapture?,
    ): List<Finding> = buildList {
        // Inspect anonymous and memory-backed labels.
        maps.forEachIndexed { index, m ->
            val p = m.path ?: return@forEachIndexed
            if (!p.contains("memfd:") || !(p.contains("zygisk") || p.contains("lsposed") ||
                    p.contains("jit-cache-zygisk"))) return@forEachIndexed
            val secondary = p.contains("lsposed")
            capture?.label(index, backing = if (secondary) 2 else 1)
            add(
                Finding(
                    ruleId = "mem.injected_memfd",
                    collector = CollectorId.C6_MEMORY_MAP,
                    confidence = Confidence.B,
                    category = Finding.Category.ZYGISK,
                    framework = if (secondary) "lsposed" else "zygisknext",
                    detail = "memfd mapping: ${m.path}",
                    raw = mapOf("path" to p),
                ),
            )
        }

        // Match known path fragments.
        maps.forEachIndexed { index, m ->
            val p = m.path ?: return@forEachIndexed
            if (knownFragments.none { p.contains(it, ignoreCase = true) }) return@forEachIndexed
            val specific = p.contains("lspd", true)
            capture?.label(index, fragment = if (specific) 2 else 1)
            add(
                Finding(
                    ruleId = "mem.known_path",
                    collector = CollectorId.C6_MEMORY_MAP,
                    confidence = Confidence.C,
                    category = Finding.Category.HOOK,
                    framework = if (specific) "lsposed" else null,
                    detail = "Suspicious mapping path: ${m.path}",
                    raw = mapOf("path" to p),
                ),
            )
        }

        // Inspect dirty executable pages in the runtime.
        privateDirty.forEach { (start, kb) ->
            val entry = maps.firstOrNull { it.start == start }
            if (entry?.path?.contains("libart") == true && kb > 0 && entry.executable) {
                if (capture != null) capture.dirty++
                add(
                    Finding(
                        ruleId = "mem.libart_cow",
                        collector = CollectorId.C6_MEMORY_MAP,
                        confidence = Confidence.B,
                        category = Finding.Category.ZYGISK,
                        framework = null,
                        detail = "libart exec segment has ${kb}KB Private_Dirty COW pages (runtime patching trace)",
                        raw = mapOf("start" to start.toString(), "kb" to kb.toString()),
                    ),
                )
            }
        }

        // Resolve descriptor links for related paths.
        fdNames.filter { it.startsWith("/data/adb") }.forEach { fd ->
            if (capture != null) capture.descriptors++
            add(
                Finding(
                    ruleId = "mem.fd_data_adb",
                    collector = CollectorId.C6_MEMORY_MAP,
                    confidence = Confidence.B,
                    category = Finding.Category.HOOK,
                    framework = null,
                    detail = "fd points into /data/adb: $fd",
                    raw = mapOf("fd" to fd.hashCode().toString(), "prefix" to "/data/adb"),
                ),
            )
        }

        // Compare loader ranges with mapped addresses.
        for (line in solist) {
            val name = line.substringBefore('\t')
            val bias = line.substringAfter('\t').toLongOrNull() ?: continue
            if (name == "[anon-linker]") continue
            val covered = maps.any { m -> bias >= m.start && bias < m.end }
            if (!covered && name.isNotBlank()) {
                if (capture != null) capture.uncovered++
                add(
                    Finding(
                        ruleId = "mem.hidden_mapping",
                        collector = CollectorId.C6_MEMORY_MAP,
                        confidence = Confidence.B,
                        category = Finding.Category.ZYGISK,
                        framework = null,
                        detail = "In linker list but invisible in maps: $name @0x${bias.toString(16)} (maps erasure trace)",
                        raw = mapOf("name" to name, "bias" to bias.toString()),
                    ),
                )
            }
        }

        // Verify that a controlled allocation appears in the observed maps.
        if (rwxProbeResult == 0) {
            add(
                Finding(
                    ruleId = "mem.maps_tampered",
                    collector = CollectorId.C6_MEMORY_MAP,
                    confidence = Confidence.A,
                    category = Finding.Category.HOOK,
                    framework = null,
                    detail = "RWX self-probe mapping invisible in maps — maps reading is hooked/tampered",
                    raw = mapOf("rwxProbe" to "0"),
                ),
            )
        }
    }
}
