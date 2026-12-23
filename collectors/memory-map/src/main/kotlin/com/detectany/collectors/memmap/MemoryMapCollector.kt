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

    override fun collect(input: ScanInput): CollectorResult = try {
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
        val findings = MemoryMapAnalyzer.analyze(maps, smaps, fdNames(), solistSnapshot, visibility)
        val review = if (visibility >= 0 && input.tier != ScanTier.L1 && installation != null)
            reviewSources(installation, maps, solistSnapshot, findings) else null
        CollectorResult(
            collector = id,
            status = if (visibility < 0) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK,
            findings = if (review?.suspectedHosting == true) findings + hostingEvidence else findings,
            meta = mapOf(
                "rwxVisibility" to visibility.toString(),
                "mappings" to maps.size.toString(),
                "execAnon" to maps.count { it.executable && it.path == null }.toString(),
            ) + CodeSourceSession.inspect(session, review),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }
}

/** Parse memory mappings. */
data class MapEntry(val start: Long, val end: Long, val perms: String, val path: String?) {
    val executable: Boolean get() = perms.contains("x")
    val writable: Boolean get() = perms.contains("w")
}

object MapsParser {
    // Match da_maps::kFields. Offsets address the source bytes, never UTF-16 indices.
    private const val STRIDE = 5

    internal fun checked(lines: List<String>): List<MapEntry> {
        val maps = parse(lines)
        check(maps.isNotEmpty() && maps.size == lines.size && maps.all { it.start < it.end }) {
            "invalid maps snapshot"
        }
        return maps
    }

    /** C6 only. A failed fast path reuses the same snapshot, never a second proc read. */
    fun parseSnapshot(bytes: ByteArray): List<MapEntry> {
        val fields = try {
            ProbeJni.parseMaps(bytes)
        } catch (_: UnsatisfiedLinkError) {
            null
        }
        return decodeSnapshot(bytes, fields)
    }

    internal fun decodeSnapshot(bytes: ByteArray, fields: LongArray?): List<MapEntry> {
        if (fields == null) return checked(bytes.inputStream().bufferedReader().use { it.readLines() })
        check(fields.isNotEmpty() && fields.size % STRIDE == 0) { "invalid maps layout" }
        return List(fields.size / STRIDE) { i ->
            val offset = i * STRIDE
            val permissionsAt = fields[offset + 2].toInt()
            val start = fields[offset + 3].toInt()
            val size = fields[offset + 4].toInt()
            if (permissionsAt == -1) {
                return@List parse(listOf(String(bytes, start, size, Charsets.UTF_8))).single()
            }
            val perms = String(bytes, permissionsAt, 4, Charsets.US_ASCII)
            val path = if (size == 0) null else String(bytes, start, size, Charsets.UTF_8)
            MapEntry(fields[offset], fields[offset + 1], perms, path)
        }
    }

    fun parse(lines: List<String>): List<MapEntry> = lines.mapNotNull { line ->
        val addr = line.substringBefore(' ').trim()
        if (!addr.contains('-')) return@mapNotNull null
        val s = addr.substringBefore('-').toLongOrNull(16) ?: return@mapNotNull null
        val e = addr.substringAfter('-').toLongOrNull(16) ?: return@mapNotNull null
        val perms = line.split(Regex("\\s+")).getOrNull(1) ?: return@mapNotNull null
        val path = line.trim().split(Regex("\\s+")).lastOrNull { it.startsWith("/") }
        MapEntry(s, e, perms, path)
    }

    /** Index private dirty memory in KB by mapping start. */
    fun parseSmapsPrivateDirty(lines: List<String>): Map<Long, Long> {
        val out = mutableMapOf<Long, Long>()
        var current: Long? = null
        for (line in lines) {
            val addr = line.substringBefore(' ').trim()
            if (addr.contains('-')) {
                current = addr.substringBefore('-').toLongOrNull(16)
            } else if (line.startsWith("Private_Dirty:")) {
                val kb = line.split(Regex("\\s+")).getOrNull(1)?.toLongOrNull()
                val c = current
                if (c != null && kb != null) out[c] = kb
            }
        }
        return out
    }
}

/** Analyze snapshots without Android dependencies. */
object MemoryMapAnalyzer {

    fun analyze(
        maps: List<MapEntry>,
        privateDirty: Map<Long, Long>,
        fdNames: List<String>,
        solist: List<String>,
        rwxProbeResult: Int,
    ): List<Finding> = buildList {
        // Inspect anonymous and memory-backed labels.
        maps.filter { m ->
            val p = m.path ?: return@filter false
            p.contains("memfd:") && (p.contains("zygisk") || p.contains("lsposed") || p.contains("jit-cache-zygisk"))
        }.forEach { m ->
            add(
                Finding(
                    ruleId = "mem.injected_memfd",
                    collector = CollectorId.C6_MEMORY_MAP,
                    confidence = Confidence.B,
                    category = Finding.Category.ZYGISK,
                    framework = if (m.path!!.contains("lsposed")) "lsposed" else "zygisknext",
                    detail = "memfd mapping: ${m.path}",
                    raw = mapOf("path" to m.path!!),
                ),
            )
        }

        // Match known path fragments.
        maps.filter { m ->
            val p = m.path ?: return@filter false
            listOf("lspd", "riru", "XposedBridge.jar", "libzygisk", "edxp").any { p.contains(it, ignoreCase = true) }
        }.forEach { m ->
            add(
                Finding(
                    ruleId = "mem.known_path",
                    collector = CollectorId.C6_MEMORY_MAP,
                    confidence = Confidence.C,
                    category = Finding.Category.HOOK,
                    framework = if (m.path!!.contains("lspd", true)) "lsposed" else null,
                    detail = "Suspicious mapping path: ${m.path}",
                    raw = mapOf("path" to m.path!!),
                ),
            )
        }

        // Inspect dirty executable pages in the runtime.
        privateDirty.forEach { (start, kb) ->
            val entry = maps.firstOrNull { it.start == start }
            if (entry?.path?.contains("libart") == true && kb > 0 && entry.executable) {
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
