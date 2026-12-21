package com.detectany.core.nativeplatform

/**
 * Prefer native process reads with a JVM fallback and injectable collector inputs.
 */
object ProcSelfReads {

    /** Bound maps input to limit memory use. */
    private const val MAX_FILE = 8 * 1024 * 1024

    /** Trim thread names and use JVM enumeration if needed. */
    fun threadComms(): List<String> =
        runCatching { ProbeJni.threadComms()?.toList() }.getOrNull()
            ?: runCatching {
                java.io.File("/proc/self/task").listFiles()
                    ?.mapNotNull { dir -> runCatching { java.io.File(dir, "comm").readText().trim() }.getOrNull() }
                    .orEmpty()
            }.getOrDefault(emptyList())

    /** Read raw bytes from the current process directory. */
    fun readBytes(path: String, maxLen: Int = MAX_FILE): ByteArray? =
        runCatching { ProbeJni.readSelfFile(path, maxLen) }.getOrNull()
            ?: runCatching {
                val f = java.io.File(path)
                if (!f.isFile) return@runCatching null
                // Bound the read because proc files can report zero length.
                val all = f.readBytes()
                if (all.size <= maxLen) all else all.copyOf(maxLen)
            }.getOrNull()

    /** Decode a process file into lines. */
    fun readLines(path: String): List<String> =
        readBytes(path)?.toString(Charsets.ISO_8859_1)?.lines() ?: emptyList()

    /** Read the first NUL-delimited argument. Return an empty string on failure. */
    fun argv0(): String =
        readBytes("/proc/self/cmdline", 4096)
            ?.toString(Charsets.ISO_8859_1)
            ?.substringBefore('\u0000')
            .orEmpty()
}
