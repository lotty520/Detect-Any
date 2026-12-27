package com.detectany.collectors.memmap

import com.detectany.data.signature.hostingTemplate
import com.detectany.identity.ModuleFamily
import com.detectany.identity.SourceFacts
import java.util.Collections
import java.util.TreeMap

/** No path, loader name or address is retained. Row order and root references last one scan. */
class MemoryObservation internal constructor(
    val visibility: Visibility, val mappings: Int, val execAnon: Int, val smapsRead: Boolean,
    val loaders: Int, val dirty: Int, val descriptors: Int, val uncovered: Int,
    val labels: List<Label>, val reviewed: Boolean, val target: Int, val sources: List<Source>,
) {
    enum class Visibility { FAILED, UNAVAILABLE, INVISIBLE, VISIBLE }
    enum class Role { ANCHOR, ENGINE, BRIDGE }
    class Source(val role: Role, val root: Int)
    class Label(val backing: Int, val fragment: Int)
}

internal class MemoryCapture {
    private val rows = TreeMap<Int, MemoryObservation.Label>()
    private val sources = mutableListOf<MemoryObservation.Source>()
    private var reviewed = false
    private var target = 0
    private var overflow = false
    var dirty = 0
    var descriptors = 0
    var uncovered = 0
    var completed: MemoryObservation? = null
        private set

    fun label(index: Int, backing: Int = 0, fragment: Int = 0) {
        val previous = rows[index]
        if (previous == null && rows.size == 64) {
            overflow = true
            return
        }
        rows[index] = MemoryObservation.Label(previous?.backing ?: backing, fragment)
    }

    fun sources(facts: SourceFacts) {
        if (hostingTemplate.version != 1) {
            overflow = true
            return
        }
        reviewed = true
        target = facts.target ?: 0
        for (module in facts.modules) {
            val name = module.fileName ?: continue
            val role = when {
                name == "libdetectany_native.so" -> MemoryObservation.Role.ANCHOR
                hostingTemplate.names[name] == ModuleFamily.ENGINE -> MemoryObservation.Role.ENGINE
                hostingTemplate.names[name] == ModuleFamily.BRIDGE -> MemoryObservation.Role.BRIDGE
                else -> continue
            }
            if (sources.size == 64) {
                overflow = true
                return
            }
            sources.add(MemoryObservation.Source(role, module.installation ?: 0))
        }
    }

    fun finish(visibility: Int, mappings: Int, execAnon: Int, smaps: Boolean, loaders: Int) {
        if (overflow || mappings !in 1..16384 || loaders > 1024 ||
            dirty > 64 || descriptors > 64 || uncovered > 64) return
        val state = when (visibility) {
            -1 -> MemoryObservation.Visibility.UNAVAILABLE
            0 -> MemoryObservation.Visibility.INVISIBLE
            1 -> MemoryObservation.Visibility.VISIBLE
            else -> return
        }
        completed = MemoryObservation(state, mappings, execAnon, smaps, loaders, dirty, descriptors, uncovered,
            Collections.unmodifiableList(rows.values.toList()), reviewed, target, Collections.unmodifiableList(sources))
    }

    fun failed() {
        completed = MemoryObservation(MemoryObservation.Visibility.FAILED, 0, 0, false, 0, 0, 0, 0,
            emptyList(), false, 0, emptyList())
    }
}
