package com.detectany.sdk

import java.security.MessageDigest

/** Ordered local v26 inputs. No file to open or code to load is selected by these names. */
class MountMemoryTargets(
    internal val provider: String,
    internal val legacy: String,
    internal val registration: String,
    backings: List<String>,
    fragments: List<String>,
    engines: List<String>,
    bridges: List<String>,
    devices: Map<String, List<Long>>,
) {
    private fun <T> copy(values: List<T>, count: Int): List<T> {
        require(values.size == count)
        return List(count) { values[it] }
    }
    internal val backings = copy(backings, 2)
    internal val fragments = copy(fragments, 5)
    internal val engines = copy(engines, 2)
    internal val bridges = copy(bridges, 2)
    internal val baselines = devices.also { require(it.size == 2) }.mapValues { copy(it.value, 3) }

    init {
        val ordered = listOf(provider, legacy, registration) + this.backings + this.fragments +
            this.engines + this.bridges + baselines.toSortedMap().flatMap { (model, row) ->
                listOf(model) + row.map { it.toString() }
            }
        require(ordered.all { s -> s.length in 1..255 && s.all { it.code in 32..126 } })
        val digest = MessageDigest.getInstance("SHA-256").digest(ordered.joinToString("\u0000").toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "bd52498f32aa5e01960aafb9a3d450de2ecf3fcf7bd4815b4f6b657144c4538e")
    }

    /** The host supplies a local system-store observation, ordered by the trusted CA profile table. */
    fun interface CertificateReader { fun read(): Certificates }

    class Certificates(val complete: Boolean, slots: List<Int>) {
        internal val indices = slots.also { require(it.size <= 6) }.toList()
        init {
            require(indices.all { it in 1..6 } && indices == indices.distinct().sorted())
        }
    }
}
