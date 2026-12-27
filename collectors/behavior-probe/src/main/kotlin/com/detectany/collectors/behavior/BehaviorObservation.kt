package com.detectany.collectors.behavior

import java.util.Collections

/** Only bounded relations leave the collector. Protocol material and diagnostics stay local. */
class BehaviorObservation internal constructor() {
    enum class Abi { UNKNOWN, ARM32, ARM64 }
    enum class Channel { NO_RESULT, INCOMPLETE, COMPLETE }
    enum class Reply { UNKNOWN, UNSUPPORTED, GATED, DIFFERENT, ERROR, MATCH, MATCH_WITH_ERROR }
    enum class Legacy { SKIPPED, DEFAULT, OTHER }
    enum class Label { UNAVAILABLE, OTHER, DENIED }
    enum class Bridge { UNKNOWN, CLEAR, STICKY }
    enum class Comparison { UNAVAILABLE, SAME, FIELDS, EXISTENCE, ERRNO }

    var failed = false
        internal set
    var abi = Abi.UNKNOWN
        internal set
    var channel = Channel.NO_RESULT
        internal set
    var reply = Reply.UNKNOWN
        internal set
    var legacy = Legacy.SKIPPED
        internal set
    var bridge = Bridge.UNKNOWN
        internal set
    private val exact = mutableListOf<Boolean>()
    private val labelRows = mutableListOf<Label>()
    private val pathRows = mutableListOf<Comparison>()
    val descriptors: List<Boolean> = Collections.unmodifiableList(exact)
    val labels: List<Label> = Collections.unmodifiableList(labelRows)
    val comparisons: List<Comparison> = Collections.unmodifiableList(pathRows)
    internal var valid = true
        private set

    internal fun descriptor(value: Boolean) {
        if (exact.size >= 32) valid = false else exact.add(value)
    }
    internal fun label(value: Label) { labelRows.add(value) }
    internal fun path(value: Comparison) { pathRows.add(value) }
}
