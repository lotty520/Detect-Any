package com.detectany.collectors.screenshare

import com.detectany.compat.platform.PlatformEnv
import com.detectany.compat.platform.Probe
import com.detectany.compat.platform.ProbeCap
import com.detectany.compat.platform.ProbeCapability
import com.detectany.core.model.CollectorId.C12_SCREEN_SHARE
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.nativeplatform.views.screen.ScreenTable
import java.io.InputStream

internal typealias Access = com.detectany.core.nativeplatform.views.screen.Access
internal typealias Endpoints = com.detectany.core.nativeplatform.views.screen.Endpoints
internal typealias ServiceState = com.detectany.core.nativeplatform.views.screen.ServiceState
internal fun serviceState(pkg: String, settings: String?) = com.detectany.core.nativeplatform.views.screen.serviceStates(listOf(pkg), settings).single()

internal object ScreenEndpoints {
    const val BYTES = ScreenTable.BYTES
    const val LINES = ScreenTable.LINES
    const val LINE = ScreenTable.LINE

    fun read(api: Int, target: Int, open: () -> InputStream): Endpoints {
        val cap = ProbeCap.status(Probe.PROC_NET_UNIX, PlatformEnv(api, target, null))
        return ScreenTable.read(cap.capability == ProbeCapability.ALLOWED, "scrcpy", open)
    }
}

internal fun remoteApps(
    packages: Map<String, String>,
    installed: (String) -> Boolean,
    services: () -> String?,
): List<Finding> = remoteApps(packages, installed, services, null)

internal fun remoteApps(
    packages: Map<String, String>,
    installed: (String) -> Boolean,
    services: () -> String?,
    facts: ScreenObservation?,
): List<Finding> {
    val matches = packages.filterKeys { pkg -> runCatching { installed(pkg) }.getOrDefault(false) }
    if (matches.isEmpty()) return emptyList()
    val settings = runCatching(services).getOrNull()
    val states = com.detectany.core.nativeplatform.views.screen.serviceStates(matches.keys.toList(), settings)
    return matches.entries.mapIndexed { index, (_, alias) ->
        val state = states[index]
        facts?.remote(alias, state)
        Finding(
            "screenshare.remote_desktop.$alias", C12_SCREEN_SHARE,
            if (state == ServiceState.ENABLED) Confidence.B else Confidence.C,
            Finding.Category.REMOTE_CONTROL, alias, "Local app list match",
            mapOf("accessibility" to state.name),
        )
    }
}

/** Sample each channel once. Only a complete channel contributes direct evidence. */
internal class ScreenSignals(private val facts: ScreenObservation? = null) {
    private val meta = linkedMapOf<String, String>()
    private val findings = mutableListOf<Finding>()

    fun channel(key: String, collect: () -> Pair<Map<String, String>, List<Finding>>) {
        val result = runCatching(collect).getOrNull()
        if (result == null) {
            meta["screen.$key"] = Access.UNAVAILABLE.name
            // Both readings depend on the same call when the entire sample throws.
            if (key == "display") meta["screen.route"] = Access.UNAVAILABLE.name
            if (key == "input") meta["screen.pointer"] = Access.UNAVAILABLE.name
            return
        }
        meta.putAll(result.first)
        findings.addAll(result.second)
    }

    fun recording(value: RecordingSnapshot) = channel("recording") {
        val visible = value.state == RecordingState.VISIBLE
        mapOf("screen.recording" to value.state.name) to if (visible) listOf(
            Finding(
                "screenshare.recording_active", C12_SCREEN_SHARE, Confidence.C, Finding.Category.SCREEN_SHARE, null,
                "Android reports an activity of this app's UID visible in a screen recording (API 35+).",
                mapOf("stateVisible" to "true"),
            ),
        ) else emptyList()
    }

    fun endpoints(read: () -> Endpoints) = channel("endpoint") {
        val sample = read()
        val counts = mutableMapOf("screen.endpoint" to sample.access.name)
        if (sample.access == Access.COMPLETE) counts["screen.endpoints"] = sample.count.toString()
        counts to if (sample.access == Access.COMPLETE && sample.count > 0) listOf(
            Finding(
                "screenshare.scrcpy_socket", C12_SCREEN_SHARE, Confidence.C, Finding.Category.SCREEN_SHARE,
                "scrcpy", "A local transport endpoint matches the calibrated prefix.",
                mapOf("count" to sample.count.toString()),
            ),
        ) else emptyList()
    }

    private fun status(): CollectorResult.Status {
        // SS-NFR-001: a probe can return UNAVAILABLE without throwing. Preserve independent evidence.
        if (findings.isNotEmpty()) return CollectorResult.Status.OK
        if (meta.isEmpty()) return CollectorResult.Status.BLOCKED
        if (Access.UNAVAILABLE.name !in meta.values) return CollectorResult.Status.OK

        // Only direct readings count. Display and route share a snapshot but may fail independently.
        val observed = meta["screen.recording"] in setOf(RecordingState.VISIBLE.name, RecordingState.NOT_VISIBLE.name) ||
            meta["screen.display"] == Access.COMPLETE.name || meta["screen.endpoint"] == Access.COMPLETE.name ||
            meta["screen.route"] in setOf("DEFAULT", "AVAILABLE", "SELECTED", "REMOTE") ||
            meta["screen.input"] in setOf("PRESENT", "NONE")
        return if (observed) CollectorResult.Status.OK else CollectorResult.Status.BLOCKED
    }

    fun result(displayEvents: Map<String, String> = emptyMap()): CollectorResult {
        facts?.capture(meta, displayEvents)
        return CollectorResult(
            collector = C12_SCREEN_SHARE,
            status = status(),
            findings = findings.toList(), meta = meta + displayEvents,
        )
    }
}
