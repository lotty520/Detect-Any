package com.detectany.collectors.codeintegrity

import java.util.Collections

class IntegrityObservation internal constructor() {
    enum class State { FAILED, UNLOCATED, LOCATED }
    enum class Entry { UNAVAILABLE, EQUAL, DIFFERENT }
    enum class Target { UNAVAILABLE, UNRESOLVED, ANONYMOUS, NO_REFERENCE, EQUAL, DIFFERENT }
    class Slot internal constructor(val symbol: Int, val target: Target)

    var state = State.UNLOCATED
        internal set
    var relocations = false
        internal set
    private val comparisons = MutableList(5) { Entry.UNAVAILABLE }
    private val imports = mutableListOf<Slot>()
    val entries: List<Entry> get() = if (state == State.LOCATED) Collections.unmodifiableList(comparisons) else emptyList()
    val slots: List<Slot> = Collections.unmodifiableList(imports)
    internal var valid = true
        private set

    internal fun compare(index: Int, complete: Boolean, equal: Boolean) {
        if (!complete) valid = false
        else comparisons[index] = if (equal) Entry.EQUAL else Entry.DIFFERENT
    }

    internal fun slot(symbol: Int, target: Target) {
        if (imports.size >= 64) valid = false
        else imports.add(Slot(symbol, target))
    }
}
