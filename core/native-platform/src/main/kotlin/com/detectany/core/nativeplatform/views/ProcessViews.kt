package com.detectany.core.nativeplatform.views

/** Shared current-process aggregates. No grading thresholds or endpoint access. */
object ProcessViews {
    private val whitespace = Regex("\\s+")

    /** External executable locations for an untrusted app. */
    val EXTERNAL_PREFIXES = java.util.Collections.unmodifiableList(listOf("/data/local/", "/sdcard/", "/storage/"))

    /** Summarize the number and size of unnamed executable regions. */
    data class RwxCoverage(val regions: Int, val bytes: Long)

    /** Exclude named and file-backed mappings. */
    fun anonRwxCoverage(mapsLines: List<String>): RwxCoverage {
        var regions = 0
        var bytes = 0L
        for (line in mapsLines) {
            if (!line.contains("rwxp")) continue
            val path = line.trim().substringAfterLast(' ', "")
            if (path.startsWith("/") || path.startsWith("[")) continue
            regions++
            bytes += line.split(whitespace, limit = 2)[0].split("-").let {
                (it.getOrNull(1)?.toLongOrNull(16) ?: 0L) - (it.getOrNull(0)?.toLongOrNull(16) ?: 0L)
            }
        }
        return RwxCoverage(regions, bytes)
    }

    // Inspect the second column in place. Avoid splitting and copying the rest of every maps row.
    private fun executable(line: String): Boolean {
        var start = -1
        var found = false
        for (i in line.indices) {
            val c = line[i]
            if (c !in ' '..'~' || (c == ' ' && i == start)) {
                return line.split(whitespace, limit = 3).getOrNull(1)?.contains('x') == true
            }
            if (c == ' ') {
                if (start >= 0) return found
                start = i + 1
            } else if (start >= 0 && c == 'x') {
                found = true
            }
        }
        return found
    }

    fun externalExecPaths(mapsLines: List<String>, prefixes: List<String> = EXTERNAL_PREFIXES) = sequence {
        for (line in mapsLines) {
            if (!executable(line)) continue
            val path = line.trim().substringAfterLast(' ', "")
            if (prefixes.any { path.startsWith(it) }) yield(path)
        }
    }
}
