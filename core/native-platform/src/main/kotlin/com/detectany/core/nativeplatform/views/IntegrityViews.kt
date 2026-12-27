package com.detectany.core.nativeplatform.views

import android.content.Context
import com.detectany.core.nativeplatform.ElfJni
import com.detectany.core.nativeplatform.NativePlatform
import com.detectany.core.nativeplatform.ProbeJni
import java.util.zip.ZipFile

/** Local references and transient comparisons. Never serialize these records. */
object IntegrityViews {
    data class OwnLibPath(val diskPath: String, val base: Long)

    const val LIB_NAME = "libdetectany_native.so"

    // textRead can temporarily change page permissions. Serialize only this JNI call across C7 rounds.
    @Synchronized
    private fun readText(address: Long, bytes: Int) = ProbeJni.textRead(address, bytes)

    /**
     * Handle extracted libraries and direct APK mappings. Verify the base against known symbol
     * bytes.
     */
    fun locateOwnLib(context: Context?, maps: List<MapEntry>, strict: Boolean = false): OwnLibPath? {
        NativePlatform.ensureLoaded()

        // Prefer a direct library mapping.
        if (!strict) maps.firstOrNull { it.path?.endsWith(LIB_NAME) == true }?.let {
            return OwnLibPath(requireNotNull(it.path), it.start)
        }

        // Use linker metadata for APK-backed libraries and verify the result.
        val disk = context?.let { extractFromApk(it) }
            ?: if (strict) return null else guessDiskPath(maps) ?: return null

        val solistEntry = ProbeJni.solist().firstOrNull { it.substringBefore('\t').endsWith(LIB_NAME) }
        val solistBase = solistEntry?.substringAfter('\t')?.toLongOrNull()
        if (solistBase == null || solistBase <= 0) return null

        // Read an exported prologue with textRead to handle execute-only pages.
        val verifySym = "Java_com_detectany_core_nativeplatform_SyscallJni_statSvc"
        val verifyVaddr = runCatching { ElfJni.exportValue(disk, verifySym) }.getOrDefault(0L)
        if (verifyVaddr == 0L) return null
        val verifyDisk = runCatching { ElfJni.readAtVaddr(disk, verifyVaddr, 16) }.getOrNull() ?: return null
        val verifyMem = runCatching { readText(solistBase + verifyVaddr, 16) }.getOrNull()

        return if (verifyDisk.size == 16 && verifyMem != null && verifyMem.contentEquals(verifyDisk)) {
            OwnLibPath(disk, solistBase) // Matching bytes confirm the base.
        } else {
            null // Reject an unverified base.
        }
    }

    private fun guessDiskPath(maps: List<MapEntry>): String? =
        maps.firstNotNullOfOrNull { m -> m.path?.takeIf { it.endsWith("/base.apk") } }

    // A universal APK can contain both libraries, in either order.
    fun referenceEntry(zip: ZipFile, abi: String) = zip.getEntry("lib/$abi/$LIB_NAME")

    /**
     * Validate the cached reference against the APK entry. Refresh atomically and verify again
     * on mismatch.
     */
    private fun extractFromApk(context: Context): String? = try {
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
            val tmp = java.io.File.createTempFile(LIB_NAME, ".tmp", context.cacheDir)
            try {
                zip.getInputStream(entry).use { input ->
                    tmp.outputStream().use { input.copyTo(it) }
                }
                if (ReferenceStamp.of(tmp) != stamp || !tmp.renameTo(out)) return null
                out.absolutePath
            } finally {
                tmp.delete()
            }
        }
    } catch (_: java.io.IOException) {
        null
    }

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

    /** Resolve only at the local comparison boundary. */
    fun localSymbol(entry: Boolean, slot: Int): String =
        if (entry) OWN_ENTRY_SYMBOLS[slot - 1] else GOT_SAMPLE_SYMBOLS.elementAt(slot - 1)

    val entryCount get() = OWN_ENTRY_SYMBOLS.size
    val importCount get() = GOT_SAMPLE_SYMBOLS.size

    class Entry(val index: Int, val address: Long, val disk: ByteArray, val memory: ByteArray) {
        val complete get() = disk.size == 32 && memory.size == 32
        val equal = disk.contentEquals(memory)
    }

    fun entries(libPath: String, base: Long): Sequence<Entry> = sequence {
        for ((index, sym) in OWN_ENTRY_SYMBOLS.withIndex()) {
            val vaddr = runCatching { ElfJni.exportValue(libPath, sym) }.getOrDefault(0L)
            if (vaddr == 0L) continue
            val disk = runCatching { ElfJni.readAtVaddr(libPath, vaddr, 32) }.getOrNull() ?: continue
            // Use textRead for execute-only pages.
            val mem = runCatching { readText(base + vaddr, 32) }.getOrNull() ?: continue
            yield(Entry(index, vaddr, disk, mem))
        }
    }

    enum class Target { UNAVAILABLE, UNRESOLVED, ANONYMOUS, NO_REFERENCE, EQUAL, DIFFERENT }
    class Import(val slot: Int, val target: Target, val resolved: Long = 0,
                 val expected: Long = 0, val path: String? = null, val compared: Boolean = false)

    fun imports(relocs: Array<String>, base: Long, maps: List<MapEntry>): Sequence<Import> = sequence {
        val is64Bit = android.os.Process.is64Bit()
        for (line in relocs) {
            val sym = line.substringBefore('\t')
            val slot = GOT_SAMPLE_SYMBOLS.indexOf(sym) + 1
            if (slot == 0) continue
            val gotVaddr = line.substringAfter('\t').toLongOrNull()
            val resolved = gotVaddr?.let {
                runCatching { readSlot(base + it, is64Bit, ::readText) }.getOrNull()
            }
            if (resolved == null || resolved == 0L) {
                yield(Import(slot, if (resolved == null) Target.UNAVAILABLE else Target.UNRESOLVED))
                continue
            }
            val path = maps.firstOrNull { resolved >= it.start && resolved < it.end }?.path
            if (path == null) {
                yield(Import(slot, Target.ANONYMOUS, resolved))
                continue
            }
            val expected = runCatching { ElfJni.exportValue(path, sym) }.getOrDefault(0L)
            val targetBase = maps.firstOrNull { it.path == path }?.start ?: 0L
            val state = when {
                expected == 0L -> Target.NO_REFERENCE
                resolved != targetBase + expected -> Target.DIFFERENT
                else -> Target.EQUAL
            }
            yield(Import(slot, state, resolved, targetBase + expected, path, expected != 0L && targetBase != 0L))
        }
    }

    fun readSlot(address: Long, is64Bit: Boolean, read: (Long, Int) -> ByteArray?): Long? {
        val width = if (is64Bit) 8 else 4
        return read(address, width)?.takeIf { it.size == width }?.let(::bytesToLong)
    }

    fun bytesToLong(b: ByteArray): Long {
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
data class ReferenceStamp(val size: Long, val crc32: Long) {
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
