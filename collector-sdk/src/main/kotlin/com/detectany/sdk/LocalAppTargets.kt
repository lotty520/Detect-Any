package com.detectany.sdk

import java.util.Collections

/** Offline only. The host binds this exact ordered list to a unique local configuration. */
class LocalAppTargets(internal val configuration: Int, targets: List<Target>) {
    internal val rows = copy(targets, 64)

    init { require(configuration > 0) }

    class Target @JvmOverloads constructor(
        names: List<String>, pins: List<String> = emptyList(), markers: List<String> = emptyList(),
    ) {
        internal val names = copy(names, 16)
        internal val pins = copy(pins, 16)
        internal val markers = copy(markers, 16)

        init {
            require(this.names.isNotEmpty() && this.names.all { it.length <= 255 && packageName.matches(it) })
            require(this.pins.all { pin.matches(it) })
            require(this.markers.all { it.length in 1..512 && it.isNotBlank() && it.all { c -> c.code in 1..255 } })
        }
    }

    private companion object {
        val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
        val pin = Regex("[a-fA-F0-9]{64}")
        fun <T> copy(values: List<T>, limit: Int): List<T> {
            val size = values.size
            require(size in 0..limit)
            return Collections.unmodifiableList(List(size) { requireNotNull(values[it]) })
        }
    }
}
