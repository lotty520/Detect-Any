package com.detectany.collectors.screenshare

import kotlin.math.roundToInt

/** Copy only bounded counters and categorical channel readings. */
class ScreenObservation internal constructor() {
    private val aliases = mutableListOf<String>()
    private val states = mutableListOf<String>()
    val services: List<String> get() = states.toList()
    fun localAlias(slot: Int) = aliases[slot]

    internal fun remote(alias: String, state: ServiceState) {
        if (states.size > 64) return
        aliases.add(alias)
        states.add(state.name)
    }

    var total = 0
        private set
    var direct = 0
        private set
    var partial = 0
        private set
    var accessibility = 0
        private set
    var virtual = 0
        private set
    var synthetic = 0
        private set
    internal fun touch(sample: InputEventMonitor.Snapshot) {
        total = sample.total
        direct = sample.directEvents
        partial = sample.partialEvents
        // With at most 200 samples, integer counts round-trip exactly.
        accessibility = (sample.accessibilityRatio * total).roundToInt()
        virtual = (sample.virtualRatio * total).roundToInt()
        synthetic = (sample.syntheticRatio * total).roundToInt()
    }

    private var channels = emptyMap<String, String>()
    operator fun get(key: String) = channels[key]
    internal fun capture(meta: Map<String, String>, history: Map<String, String>) {
        val allowed = setOf(
            "screen.recording", "screen.display", "screen.route", "screen.location", "screen.selfTool",
            "screen.association", "screen.input", "screen.pointer", "screen.endpoint", "screen.endpoints",
            "screen.apps", "screen.debug", "screen.touch", "adbEnabled", "wirelessDebuggingEnabled",
            "developerModeEnabled", "appDebuggable", "debuggerAttached", "screen.displayEvents",
            "screen.displayAdded", "screen.displayRemoved", "screen.displayChanged",
        )
        channels = (meta + history).filterKeys { it in allowed }
    }
}
