package com.detectany.core.model

/** One observation per scheduled signature. Failures are a subset of inaccessible paths. */
data class PathCoverage(val present: Int, val absent: Int, val inaccessible: Int, val failed: Int) {
    init {
        require(present >= 0 && absent >= 0 && failed in 0..inaccessible)
        require(present.toLong() + absent + inaccessible <= Int.MAX_VALUE)
    }

    val resolved get() = present + absent
    val probed get() = resolved + inaccessible
    val status get() = when {
        resolved == 0 -> CollectorResult.Status.BLOCKED
        inaccessible > 0 -> CollectorResult.Status.DEGRADED
        else -> CollectorResult.Status.OK
    }

    fun toMeta() = mapOf(
        "probed" to probed.toString(), "degraded" to inaccessible.toString(),
        "present" to present.toString(), "absent" to absent.toString(),
        "inaccessible" to inaccessible.toString(), "failed" to failed.toString(),
    )

    companion object {
        /** Only validated, internally consistent counts can justify a platform restriction. */
        fun from(result: CollectorResult): PathCoverage? {
            if (result.collector != CollectorId.C1_PATH) return null
            val m = result.meta
            fun count(key: String) = m[key]?.toIntOrNull()?.takeIf { it >= 0 }
            val present = count("present") ?: return null
            val absent = count("absent") ?: return null
            val inaccessible = count("inaccessible") ?: return null
            val failed = count("failed") ?: return null
            if (present.toLong() + absent + inaccessible != count("probed")?.toLong() ||
                failed > inaccessible || inaccessible != count("degraded")) return null
            return PathCoverage(present, absent, inaccessible, failed).takeIf { it.status == result.status }
        }
    }
}
