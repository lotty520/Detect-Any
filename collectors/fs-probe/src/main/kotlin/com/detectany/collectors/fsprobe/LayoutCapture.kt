package com.detectany.collectors.fsprobe

import com.detectany.core.model.SignatureEntries.PathEntry
import java.util.Collections

/** Facts for a single approved layout. Only the local verifier resolves dynamic rule suffixes. */
class LayoutCapture internal constructor(private val targets: List<PathEntry>) {
    enum class Source { OTHER, REGISTERED, LEGACY }
    enum class Layers { NONE, TRACE, BACKING, WRITABLE }
    class Overlay(val source: Source, val layers: Layers, val stockShape: Boolean)
    class Compiler(val slot: Int, val corroborated: Boolean)

    companion object {
        fun compilerTargets(paths: List<PathEntry>) = paths.filter {
            it.framework != null && MODULE_DIRECTORY.matches(it.path)
        }
    }

    private val rows = mutableListOf<Overlay>()
    private val shared = mutableListOf<Boolean>()
    private val localIds = mutableListOf<Int>()
    private val candidates = mutableListOf<Compiler>()
    val overlays: List<Overlay> = Collections.unmodifiableList(rows)
    val compilers: List<Compiler> = Collections.unmodifiableList(candidates)
    var caDirectory = false
        internal set
    var sourceCount = 0
        internal set
    var debugCount = 0
        internal set
    var pair = false
        internal set
    var layoutPoint = false
        internal set
    var shapeConfirmed = false
        internal set
    var etcDeclared = false
        internal set
    var overlayConfirmed = false
        internal set
    internal var compatible = true
        private set

    internal fun compiler(signature: PathEntry?, corroborated: Boolean) {
        val slot = if (signature == null) 0 else targets.indexOf(signature) + 1
        if (candidates.size >= 16 || (slot == 0 && signature != null)) compatible = false
        else candidates.add(Compiler(slot, corroborated))
    }

    internal fun overlay(point: String, source: Source, layers: Layers, stockShape: Boolean) {
        if (rows.size >= 64) {
            compatible = false
            return
        }
        rows.add(Overlay(source, layers, stockShape))
        shared.add(point.contains("/adb/modules", ignoreCase = true))
        localIds.add(point.hashCode())
    }

    fun sharedGroup(slot: Int) = shared[slot - 1]
    fun localOverlayRule(slot: Int) = "mount.overlay.${localIds[slot - 1].toUInt()}"
    internal fun completed() = takeIf { compatible && sourceCount <= 64 && debugCount <= 64 }
}
