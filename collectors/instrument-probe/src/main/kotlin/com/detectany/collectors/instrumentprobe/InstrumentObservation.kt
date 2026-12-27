package com.detectany.collectors.instrumentprobe

import java.util.Collections
import java.util.TreeMap

/** Only the local verifier resolves the per-scan endpoint suffix. */
class InstrumentObservation internal constructor() {
    enum class Transport { NONE, DIRECT, UPGRADED }
    private val rows = TreeMap<Int, Int>()
    private var localPort: Int? = null
    val masks: List<Int> get() = rows.values.toList()
    var quality: Map<String, String> = emptyMap()
        private set
    var failed = false
        internal set
    var threads = 0
        internal set
    var glib = 0
        internal set
    var regions = 0
        internal set
    var bytes = 0L
        internal set
    /** Zero for none, one for independent, two through eight for the first overlapping keyword. */
    var external = 0
        internal set
    var transport = Transport.NONE
        private set
    internal var valid = true
        private set
    private var matched = 0

    internal fun mapping(index: Int, keyword: Int) {
        if (rows.size == 64 && index !in rows) {
            valid = false
            return
        }
        val bit = 1 shl keyword
        matched = matched or bit
        rows[index] = (rows[index] ?: 0) or bit
    }

    internal fun externalPath(path: String, keywords: List<Pair<String, String>>) {
        if (!valid || external == 1) return
        val index = keywords.indices.firstOrNull {
            matched and (1 shl it) != 0 && path.contains(keywords[it].first, ignoreCase = true)
        }
        if (index == null) external = 1 else if (external == 0) external = index + 2
    }

    internal fun endpoint(port: Int, type: String) {
        localPort = port
        transport = when (type) {
            C9Analyzer.TRANSPORT_DBUS_AUTH -> Transport.DIRECT
            C9Analyzer.TRANSPORT_WEBSOCKET -> Transport.UPGRADED
            else -> { valid = false; Transport.NONE }
        }
    }

    fun localEndpointRule() = "frida.dbus.port${checkNotNull(localPort)}"

    internal fun complete(states: Map<String, String>) {
        quality = Collections.unmodifiableMap(states.toMap())
        if (regions !in 0..16384 || bytes !in 0..Int.MAX_VALUE.toLong()) valid = false
    }
}
