package com.detectany.compat.platform

/**
 * Kernel version extracted from a release string that may include vendor suffixes.
 */
data class KernelVersion(val major: Int, val minor: Int, val patch: Int) : Comparable<KernelVersion> {

    override fun compareTo(other: KernelVersion): Int = comparator.compare(this, other)

    companion object {
        private val comparator = compareBy(
            KernelVersion::major,
            KernelVersion::minor,
            KernelVersion::patch,
        )

        /** Use the conservative policy on parse failure. */
        fun parse(release: String): KernelVersion? {
            val head = release.substringBefore('-')
            val parts = head.split('.')
            if (parts.size < 2) return null
            val major = parts[0].toIntOrNull() ?: return null
            val minor = parts[1].toIntOrNull() ?: return null
            val patch = parts.getOrNull(2)?.takeWhile { it.isDigit() }?.toIntOrNull() ?: 0
            return KernelVersion(major, minor, patch)
        }
    }
}
