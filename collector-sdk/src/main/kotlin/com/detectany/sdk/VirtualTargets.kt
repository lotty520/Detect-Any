package com.detectany.sdk

import java.security.MessageDigest
import java.util.Collections

/** Only the approved local order can select hardware files or assign wire positions. */
class VirtualTargets(builds: List<String>, hardware: List<String>, renderers: List<String>) {
    private fun copy(input: List<String>, size: Int): List<String> {
        require(input.size == size)
        return Collections.unmodifiableList(List(size) { input[it] })
    }
    internal val builds = copy(builds, 9)
    internal val hardware = copy(hardware, 7)
    internal val renderers = copy(renderers, 6)

    init {
        val ordered = this.builds + this.hardware + this.renderers
        require(ordered.all { it.length in 1..255 && it.all { c -> c.code in 32..126 } })
        val digest = MessageDigest.getInstance("SHA-256").digest(ordered.joinToString("\u0000").toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "0e3621bd44d53fd129989c92ed1040133689c41da64f0c0a915b591f0edadedd")
    }
}
