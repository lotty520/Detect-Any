package com.detectany.sdk

import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
/** The host may supply a bounded local observation. No target tables or remote parameters. */
object InstrumentTargets {
    /** Supply an existing result for this round. Do not connect to any endpoint. */
    fun interface EndpointReader { fun read(budgetMs: Int): Endpoint }

    // Factories keep the host API usable without a direct dependency on the wire module.
    @JvmStatic fun direct(port: Int) = Endpoint(Quality.QUALITY_OK, Transport.TRANSPORT_DIRECT, port)
    @JvmStatic fun upgraded(port: Int) = Endpoint(Quality.QUALITY_OK, Transport.TRANSPORT_UPGRADED, port)
    @JvmStatic fun noMatch() = Endpoint(Quality.QUALITY_OK, Transport.TRANSPORT_NONE)
    @JvmStatic fun unavailable() = Endpoint(Quality.QUALITY_UNAVAILABLE, Transport.TRANSPORT_NONE)

    class Endpoint(val quality: Quality, val transport: Transport, val matchedPort: Int? = null) {
        init {
            require(matchedPort == null || matchedPort in 1..65535)
            require((transport == Transport.TRANSPORT_DIRECT || transport == Transport.TRANSPORT_UPGRADED)
                == (matchedPort != null))
            require(quality != Quality.QUALITY_UNSPECIFIED && quality != Quality.UNRECOGNIZED)
            require(transport != Transport.TRANSPORT_UNSPECIFIED && transport != Transport.UNRECOGNIZED)
            if (quality == Quality.QUALITY_UNAVAILABLE || quality == Quality.QUALITY_NOT_PLANNED) {
                require(transport == Transport.TRANSPORT_NONE)
            }
        }
    }
}
