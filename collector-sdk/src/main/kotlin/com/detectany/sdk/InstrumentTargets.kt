package com.detectany.sdk

import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import java.security.MessageDigest
import java.util.Collections

/** The SDK never accepts an address or port. Hosts can supply a bounded local observation. */
class InstrumentTargets(mappings: List<String>, threads: List<String>) {
    private fun copy(values: List<String>, size: Int): List<String> {
        require(values.size == size)
        return Collections.unmodifiableList(List(size) { values[it] })
    }
    internal val mappings = copy(mappings, 7)
    internal val threads = copy(threads, 2)

    init {
        val values = this.mappings + this.threads
        require(values.all { s -> s.length in 1..64 && s.all { it.code in 32..126 } })
        val digest = MessageDigest.getInstance("SHA-256").digest(values.joinToString("\u0000").toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "7614563623f68b554f0d9b1fea5792303ce120f93da3b1d02f8d1c9a685333ab")
    }

    fun interface EndpointReader { fun read(budgetMs: Int): Endpoint }

    class Endpoint(val quality: Quality, val transport: Transport) {
        init {
            require(quality != Quality.QUALITY_UNSPECIFIED && quality != Quality.UNRECOGNIZED)
            require(transport != Transport.TRANSPORT_UNSPECIFIED && transport != Transport.UNRECOGNIZED)
            if (quality == Quality.QUALITY_UNAVAILABLE || quality == Quality.QUALITY_NOT_PLANNED) {
                require(transport == Transport.TRANSPORT_NONE)
            }
        }
    }
}
