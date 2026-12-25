package com.detectany.app

import com.detectany.collectors.fsprobe.MountEntry
import com.detectany.core.model.ScanTier

internal enum class ViewMode { RO, RW, UNKNOWN }
internal enum class ExplicitLayer { NONE, UPPER, WORK, BOTH, UNKNOWN }
internal enum class TemplateStatus { NONE, VERIFIED, UNVERIFIED, CONFLICT }

internal data class OverlayFlags(
    val mount: ViewMode = ViewMode.UNKNOWN,
    val superblock: ViewMode = ViewMode.UNKNOWN,
    val explicit: ExplicitLayer = ExplicitLayer.UNKNOWN,
) {
    val effective get() = when {
        mount == ViewMode.UNKNOWN || superblock == ViewMode.UNKNOWN -> ViewMode.UNKNOWN
        mount == ViewMode.RO || superblock == ViewMode.RO -> ViewMode.RO
        else -> ViewMode.RW
    }
}

internal fun selectedRevision(value: String?, mode: SlmMode, tier: ScanTier): Int? {
    if (tier == ScanTier.L1 || mode == SlmMode.OFF) return null
    return when (value) {
        null, "1" -> 1
        "2" -> 2.takeIf { mode == SlmMode.OVERLAY }
        else -> null
    }
}

private val layerKeys = setOf("lowerdir", "upperdir", "workdir")
private fun mode(options: List<String>): ViewMode {
    val flag = options.singleOrNull { it.substringBefore('=').let { key -> key == "ro" || key == "rw" } }
    return when (flag) {
        "ro" -> ViewMode.RO
        "rw" -> ViewMode.RW
        else -> ViewMode.UNKNOWN
    }
}

private fun malformed(options: List<String>): Boolean {
    val keys = mutableSetOf<String>()
    return options.any { opt ->
        val key = opt.substringBefore('=')
        key.isEmpty() || !keys.add(key) || '\\' in opt || opt.endsWith('=') ||
            opt.any { it <= ' ' } || layerKeys.any { key.startsWith(it) && key != it } ||
            key.startsWith("datadir")
    }
}

private fun canonical(path: String, prefix: String = "/"): Boolean =
    path.startsWith(prefix) && path.removePrefix(prefix).split('/').none { it.isEmpty() || it == "." || it == ".." }

// SLM2-FR-001. Parse both flag groups before interpreting the layer list.
internal class OverlayReview private constructor(
    val flags: OverlayFlags,
    val reason: SlmReason?,
    val layers: List<String>,
) {
    companion object {
        fun parse(entry: MountEntry): OverlayReview {
            var flags = OverlayFlags(mode(entry.mountOpts), mode(entry.superOpts))
            fun stop(reason: SlmReason) = OverlayReview(flags, reason, emptyList())
            if (malformed(entry.mountOpts) || malformed(entry.superOpts) ||
                entry.mountOpts.any { it.substringBefore('=') in layerKeys }
            ) return stop(SlmReason.MALFORMED)
            val options = entry.superOpts.associate { it.substringBefore('=') to it.substringAfter('=', "") }
            val upper = options["upperdir"]
            val work = options["workdir"]
            if (listOfNotNull(upper, work).any { !canonical(it) || ':' in it }) return stop(SlmReason.MALFORMED)
            flags = flags.copy(explicit = when {
                upper != null && work != null -> ExplicitLayer.BOTH
                upper != null -> ExplicitLayer.UPPER
                work != null -> ExplicitLayer.WORK
                else -> ExplicitLayer.NONE
            })
            if (flags.effective == ViewMode.UNKNOWN) return stop(SlmReason.MALFORMED)
            val layers = options["lowerdir"]?.split(':') ?: return stop(SlmReason.MALFORMED)
            if (layers.size > MountIndex.LAYERS) return stop(SlmReason.LIMIT)
            if (layers.toSet().size != layers.size || layers.withIndex().any { (i, path) ->
                    !canonical(path) && !(i == layers.lastIndex && canonical(path, "./"))
                }) return stop(SlmReason.MALFORMED)
            if (flags.explicit != ExplicitLayer.NONE) return stop(SlmReason.LAYERED)
            if (flags.effective == ViewMode.RW) return stop(SlmReason.NOT_RO)
            return OverlayReview(flags, null, layers)
        }
    }
}
