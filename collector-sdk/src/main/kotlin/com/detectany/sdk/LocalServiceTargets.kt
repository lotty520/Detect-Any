package com.detectany.sdk

import java.util.Collections

/** Local hints for enabled services only. Never populate these sets from a request. */
class LocalServiceTargets @JvmOverloads constructor(
    internal val configuration: Int,
    known: Set<String> = emptySet(), markers: Set<String> = emptySet(), allowed: Set<String> = emptySet(),
) {
    private fun copy(input: Set<String>): Set<String> {
        require(input.size <= 256)
        val result = LinkedHashSet<String>()
        for (value in input) {
            require(value.length in 1..255 && value.isNotBlank() && '\u0000' !in value)
            require(result.size < 256 && result.add(value))
        }
        return Collections.unmodifiableSet(result)
    }
    internal val known = copy(known)
    internal val markers = copy(markers)
    internal val allowed = copy(allowed)

    init { require(configuration > 0) }
}
