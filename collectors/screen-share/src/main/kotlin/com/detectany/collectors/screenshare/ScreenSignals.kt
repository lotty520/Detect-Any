package com.detectany.collectors.screenshare

import com.detectany.compat.platform.PlatformEnv
import com.detectany.compat.platform.Probe
import com.detectany.compat.platform.ProbeCap
import com.detectany.compat.platform.ProbeCapability
import com.detectany.core.model.CollectorId.C12_SCREEN_SHARE
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import java.io.IOException
import java.io.InputStream

internal enum class Access { COMPLETE, UNKNOWN, TRUNCATED, UNAVAILABLE, INSUFFICIENT, NOT_CONFIGURED }

internal data class Endpoints(val access: Access, val count: Int = 0)

internal object ScreenEndpoints {
    const val BYTES = 256 * 1024
    const val LINES = 2048
    const val LINE = 2048
    private val columns = Regex("\\s+")
    private val socket = Regex("@scrcpy_[^\\s\\u0000]+")

    fun read(api: Int, target: Int, open: () -> InputStream): Endpoints {
        val cap = ProbeCap.status(Probe.PROC_NET_UNIX, PlatformEnv(api, target, null))
        if (cap.capability != ProbeCapability.ALLOWED) return Endpoints(Access.UNAVAILABLE)
        return try {
            open().buffered().use { stream ->
                val row = StringBuilder()
                var lines = 0
                var hits = 0
                var bytes = 0
                while (true) {
                    val char = stream.read()
                    if (char < 0 && row.isEmpty()) break
                    if ((char >= 0 && ++bytes > BYTES) || lines >= LINES) return Endpoints(Access.TRUNCATED)
                    if (char < 0 || char == 10) {
                        val fields = row.toString().trimStart().split(columns, limit = 8)
                        if (fields.size == 8 && fields[0].endsWith(':') && fields[6].toLongOrNull() != null &&
                            socket.matches(fields[7])) hits++
                        lines++
                        row.clear()
                    } else {
                        if (row.length >= LINE) return Endpoints(Access.TRUNCATED)
                        row.append(char.toChar())
                    }
                }
                if (lines == 0) Endpoints(Access.UNKNOWN) else Endpoints(Access.COMPLETE, hits)
            }
        } catch (_: IOException) {
            Endpoints(Access.UNAVAILABLE)
        } catch (_: SecurityException) {
            Endpoints(Access.UNAVAILABLE)
        }
    }
}

internal enum class ServiceState { ENABLED, NOT_LISTED, UNKNOWN }

internal fun serviceState(pkg: String, settings: String?): ServiceState {
    if (settings.isNullOrBlank()) return ServiceState.UNKNOWN
    var malformed = false
    val component = Regex("""([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*)/\.?[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*""")
    for (entry in settings.splitToSequence(':')) {
        val match = component.matchEntire(entry)
        if (match == null) malformed = true
        else if (match.groupValues[1] == pkg) return ServiceState.ENABLED
    }
    return if (malformed) ServiceState.UNKNOWN else ServiceState.NOT_LISTED
}

internal fun remoteApps(
    packages: Map<String, String>,
    installed: (String) -> Boolean,
    services: () -> String?,
): List<Finding> {
    val matches = packages.filterKeys { pkg -> runCatching { installed(pkg) }.getOrDefault(false) }
    if (matches.isEmpty()) return emptyList()
    val settings = runCatching(services).getOrNull()
    return matches.map { (pkg, alias) ->
        val state = serviceState(pkg, settings)
        Finding(
            "screenshare.remote_desktop.$alias", C12_SCREEN_SHARE,
            if (state == ServiceState.ENABLED) Confidence.B else Confidence.C,
            Finding.Category.REMOTE_CONTROL, alias, "Local app list match",
            mapOf("accessibility" to state.name),
        )
    }
}

/** Sample each channel once. Only a complete channel contributes direct evidence. */
internal class ScreenSignals {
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

    fun result(displayEvents: Map<String, String> = emptyMap()) = CollectorResult(
        collector = C12_SCREEN_SHARE,
        status = status(),
        findings = findings.toList(), meta = meta + displayEvents,
    )
}
