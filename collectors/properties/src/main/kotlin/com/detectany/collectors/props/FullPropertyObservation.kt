package com.detectany.collectors.props

/** L2-only relations. File names and unbounded property strings never leave the reader. */
class FullPropertyObservation internal constructor() {
    internal val predicates = mutableListOf<Boolean>()
    internal val pairs = mutableListOf<Int>()
    private val areaIds = mutableListOf<Int>()
    private val areaStates = mutableListOf<Int>()
    val matches get() = predicates.toList()
    val relations get() = pairs.toList()
    val areas get() = areaStates.toList()
    var boot = 0
        internal set
    var residue = false
        internal set
    var debug = false
        internal set
    var testKeys = false
        internal set

    internal fun area(file: PropertyCollector.PropertyAreaFile) {
        if (areaStates.size > 64) return
        val key = file.name.hashCode()
        if (key !in areaIds) areaIds.add(key)
        // Dense local groups preserve duplicate IDs without exporting stable identifiers.
        areaStates.add((areaIds.indexOf(key) shl 2) or (if (!file.readable) 1 else 0) or
            (if (file.size == 0L) 2 else 0))
    }
}
