package com.detectany.core.nativeplatform

/**
 * Compare on-disk symbols with the process mapping.
 */
object ElfJni {
    init { NativePlatform.ensureLoaded() }

    /** Return the symbol value from the dynamic table or zero on failure. */
    external fun exportValue(path: String, symbol: String): Long

    /** Load address observed in the current process. */
    external fun mappedBase(path: String): Long

    /**
     * Use dynamic lookup as a test reference only.
     */
    external fun dlsymAddress(symbol: String): Long

    /** Read the file-backed virtual range or return null. */
    external fun readAtVaddr(path: String, vaddr: Long, len: Int): ByteArray?

    /** Return symbol names and relocation offsets for GOT checks. */
    external fun relocations(path: String): Array<String>
}

/** Combine the load base with the relative symbol address. */
class ElfInspector {
    fun expectedRuntimeAddress(path: String, symbol: String): Long? {
        val value = ElfJni.exportValue(path, symbol)
        val base = ElfJni.mappedBase(path)
        return if (value != 0L && base != 0L) base + value else null
    }
}
