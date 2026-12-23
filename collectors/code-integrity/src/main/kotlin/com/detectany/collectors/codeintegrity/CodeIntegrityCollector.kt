package com.detectany.collectors.codeintegrity

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import android.content.Context
import com.detectany.core.model.ScanInput
import com.detectany.core.nativeplatform.ElfJni
import com.detectany.core.nativeplatform.NativePlatform
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.collectors.memmap.MapsParser
import java.util.zip.ZipFile

/**
 * C7 checks function entries and import slots against an independent ELF reference.
 */
class CodeIntegrityCollector(
    private val ownLib: () -> OwnLibPath? = { locateOwnLib() },
    private val mapsReader: () -> List<String> = { java.io.File("/proc/self/maps").readLines() },
) : Collector {

    /** Library location and reference file. */
    data class OwnLibPath(val diskPath: String, val base: Long)

    override val id: CollectorId = CollectorId.C7_CODE_INTEGRITY

    override fun collect(input: ScanInput): CollectorResult {
        return try {
            val loc = ownLib()
                ?: return CollectorResult(collector = id, status = CollectorResult.Status.DEGRADED, meta = mapOf("reason" to "own lib not located"))
            val maps = MapsParser.parse(mapsReader())
            val findings = IntegrityAnalyzer.checkPrologues(loc.diskPath, loc.base) +
                IntegrityAnalyzer.checkGot(loc.diskPath, loc.base, maps)
            CollectorResult(
                collector = id,
                status = CollectorResult.Status.OK,
                findings = findings,
                meta = mapOf("lib" to loc.diskPath, "base" to loc.base.toString()),
            )
        } catch (e: Throwable) {
            CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
        }
    }

    companion object {
        internal const val LIB_NAME = "libdetectany_native.so"

        /**
         * Handle extracted libraries and direct APK mappings. Verify the base against known symbol
         * bytes.
         */
        fun locateOwnLib(context: Context? = null): OwnLibPath? {
            NativePlatform.ensureLoaded()
            val maps = MapsParser.parse(java.io.File("/proc/self/maps").readLines())

            // Prefer a direct library mapping.
            maps.firstOrNull { it.path?.endsWith(LIB_NAME) == true }?.let {
                return OwnLibPath(it.path!!, it.start)
            }

            // Use linker metadata for APK-backed libraries and verify the result.
            val disk = context?.let { extractFromApk(it) } ?: guessDiskPath(maps) ?: return null
            val diskBytes = runCatching { java.io.File(disk).readBytes() }.getOrNull() ?: return null

            val solistEntry = ProbeJni.solist().firstOrNull { it.substringBefore('\t').endsWith(LIB_NAME) }
            val solistBase = solistEntry?.substringAfter('\t')?.toLongOrNull()
            if (solistBase == null || solistBase <= 0) return null

            // Read an exported prologue with textRead to handle execute-only pages.
            val verifySym = "Java_com_detectany_core_nativeplatform_SyscallJni_statSvc"
            val verifyVaddr = runCatching { ElfJni.exportValue(disk, verifySym) }.getOrDefault(0L)
            if (verifyVaddr == 0L) return null
            val verifyDisk = runCatching { ElfJni.readAtVaddr(disk, verifyVaddr, 16) }.getOrNull() ?: return null
            val verifyMem = runCatching { ProbeJni.textRead(solistBase + verifyVaddr, 16) }.getOrNull()

            return if (verifyMem != null && verifyMem.contentEquals(verifyDisk)) {
                OwnLibPath(disk, solistBase) // Matching bytes confirm the base.
            } else {
                android.util.Log.w("C7", "locateOwnLib symbol verification failed disk=$disk solistBase=$solistBase memNull=${verifyMem == null}")
                null // Reject an unverified base.
            }
        }

        private fun leInt(b: ByteArray, off: Int): Long {
            var v = 0L
            for (i in 3 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
            return v
        }

        private fun leLong(b: ByteArray, off: Int): Long {
            var v = 0L
            for (i in 7 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
            return v
        }

        private fun guessDiskPath(maps: List<com.detectany.collectors.memmap.MapEntry>): String? =
            maps.firstNotNullOfOrNull { m -> m.path?.takeIf { it.endsWith("/base.apk") } }

        // A universal APK can contain both libraries, in either order.
        internal fun referenceEntry(zip: ZipFile, abi: String) = zip.getEntry("lib/$abi/$LIB_NAME")

        /**
         * Validate the cached reference against the APK entry. Refresh atomically and verify again
         * on mismatch.
         */
        private fun extractFromApk(context: Context): String? = runCatching {
            val ai = context.applicationInfo
            ZipFile(ai.sourceDir).use { zip ->
                val entry = referenceEntry(zip, ProbeJni.compiledAbi()) ?: return null
                val stamp = ReferenceStamp(entry.size, entry.crc)
                // Try the extracted copy before the cache.
                listOf(java.io.File(ai.nativeLibraryDir, LIB_NAME), java.io.File(context.cacheDir, LIB_NAME))
                    .firstOrNull { it.isFile && ReferenceStamp.of(it) == stamp }
                    ?.let { return it.absolutePath }
                // Write a temporary file and replace the cache before rechecking.
                val out = java.io.File(context.cacheDir, LIB_NAME)
                val tmp = java.io.File(context.cacheDir, "$LIB_NAME.tmp")
                zip.getInputStream(entry).use { input ->
                    java.io.FileOutputStream(tmp).use { input.copyTo(it) }
                }
                if (ReferenceStamp.of(tmp) != stamp) {
                    // Do not trust incomplete or concurrently replaced data.
                    tmp.delete()
                    return null
                }
                if (!tmp.renameTo(out)) {
                    tmp.delete()
                    return null
                }
                out.absolutePath
            }
        }.getOrNull()
    }
}

/** Keep comparisons independent of native reads for host testing. */
object IntegrityAnalyzer {

    /** Check exported JNI entry points. */
    private val OWN_ENTRY_SYMBOLS = listOf(
        "Java_com_detectany_core_nativeplatform_SyscallJni_statSvc",
        "Java_com_detectany_core_nativeplatform_SyscallJni_statLibc",
        "Java_com_detectany_core_nativeplatform_ElfJni_exportValue",
        "Java_com_detectany_core_nativeplatform_ProbeJni_ksuProbe",
        "Java_com_detectany_core_nativeplatform_PropJni_propList",
    )

    /**
     * Sample imports using the resolved library range.
     */
    private val GOT_SAMPLE_SYMBOLS = setOf("openat", "close", "read", "write", "mmap", "mprotect")

    /** Local to one diagnostic scan. Count distinct imports separately from relocation slots. */
    internal class Coverage {
        val entryTotal = OWN_ENTRY_SYMBOLS.size
        val importTotal = GOT_SAMPLE_SYMBOLS.size
        var entriesCompared = 0
        var slots = 0
        var slotsCompared = 0
        var hasRelocations = false
        val imports = mutableSetOf<String>()
        val compared = mutableSetOf<String>()
    }

    /**
     * Compare the in-memory function entry with the reference bytes.
     */
    fun checkPrologues(libPath: String, base: Long): List<Finding> = checkPrologues(libPath, base, null)

    internal fun checkPrologues(libPath: String, base: Long, coverage: Coverage?): List<Finding> {
        val findings = mutableListOf<Finding>()
        for (sym in OWN_ENTRY_SYMBOLS) {
            val vaddr = runCatching { ElfJni.exportValue(libPath, sym) }.getOrDefault(0L)
            if (vaddr == 0L) continue
            val disk = runCatching { ElfJni.readAtVaddr(libPath, vaddr, 32) }.getOrNull() ?: continue
            // Use textRead for execute-only pages.
            val mem = runCatching { ProbeJni.textRead(base + vaddr, 32) }.getOrNull() ?: continue
            if (coverage != null && disk.size == 32 && mem.size == 32) coverage.entriesCompared++
            if (!disk.contentEquals(mem)) {
                findings.add(
                    Finding(
                        ruleId = "integrity.prologue.$sym",
                        collector = CollectorId.C7_CODE_INTEGRITY,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "Collector entry prologue rewritten: $sym (memory bytes != disk bytes)",
                        raw = mapOf(
                            "symbol" to sym,
                            "vaddr" to vaddr.toString(16),
                            "disk" to disk.take(12).joinToString("") { "%02x".format(it) },
                            "mem" to mem.take(12).joinToString("") { "%02x".format(it) },
                        ),
                    ),
                )
            }
        }
        return findings
    }

    /**
     * An import target should fall within a known library mapping.
     */
    fun checkGot(libPath: String, base: Long, maps: List<com.detectany.collectors.memmap.MapEntry>): List<Finding> =
        checkGot(libPath, base, maps, null)

    internal fun checkGot(
        libPath: String, base: Long, maps: List<com.detectany.collectors.memmap.MapEntry>, coverage: Coverage?,
    ): List<Finding> {
        val findings = mutableListOf<Finding>()
        val relocs = runCatching { ElfJni.relocations(libPath) }.getOrDefault(emptyArray())
        coverage?.hasRelocations = relocs.isNotEmpty()
        val is64Bit = android.os.Process.is64Bit()
        for (line in relocs) {
            val sym = line.substringBefore('\t')
            if (sym !in GOT_SAMPLE_SYMBOLS) continue
            if (coverage != null) {
                coverage.slots++
                coverage.imports.add(sym)
            }
            val gotVaddr = line.substringAfter('\t').toLongOrNull() ?: continue
            val resolved = runCatching {
                readSlot(base + gotVaddr, is64Bit, ProbeJni::textRead)
            }.getOrNull() ?: continue
            if (resolved == 0L) continue
            val target = maps.firstOrNull { resolved >= it.start && resolved < it.end }
            if (target?.path == null) {
                // The target lies outside known libraries.
                findings.add(
                    Finding(
                        ruleId = "integrity.got_anon.$sym",
                        collector = CollectorId.C7_CODE_INTEGRITY,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "GOT[$sym] resolves into anonymous region 0x${resolved.toString(16)} (trampoline signature)",
                        raw = mapOf("symbol" to sym, "resolved" to resolved.toString(16)),
                    ),
                )
                continue
            }
            val expected = runCatching { ElfJni.exportValue(target.path!!, sym) }.getOrDefault(0L)
            val targetBase = maps.firstOrNull { it.path == target.path }?.start ?: 0L
            if (coverage != null && expected != 0L && targetBase != 0L) {
                coverage.slotsCompared++
                coverage.compared.add(sym)
            }
            if (expected != 0L && resolved != targetBase + expected) {
                findings.add(
                    Finding(
                        ruleId = "integrity.got_hooked.$sym",
                        collector = CollectorId.C7_CODE_INTEGRITY,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "GOT[$sym] resolves to 0x${resolved.toString(16)}, expected 0x${(targetBase + expected).toString(16)} per disk (target ${target.path})",
                        raw = mapOf("symbol" to sym, "resolved" to resolved.toString(16), "expected" to (targetBase + expected).toString(16), "targetLib" to (target.path ?: "")),
                    ),
                )
            }
        }
        return findings
    }

    internal fun readSlot(address: Long, is64Bit: Boolean, read: (Long, Int) -> ByteArray?): Long? {
        val width = if (is64Bit) 8 else 4
        return read(address, width)?.takeIf { it.size == width }?.let(::bytesToLong)
    }

    internal fun bytesToLong(b: ByteArray): Long {
        var v = 0L
        for (i in b.indices.reversed()) {
            v = (v shl 8) or (b[i].toLong() and 0xFF)
        }
        return v
    }
}

/**
 * Match the APK entry size and CRC. An unavailable stamp means the reference is untrusted.
 */
internal data class ReferenceStamp(val size: Long, val crc32: Long) {
    companion object {
        fun of(file: java.io.File): ReferenceStamp? = runCatching {
            if (!file.isFile) return null
            val crc = java.util.zip.CRC32()
            file.inputStream().use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    crc.update(buf, 0, n)
                }
            }
            ReferenceStamp(file.length(), crc.value)
        }.getOrNull()
    }
}
