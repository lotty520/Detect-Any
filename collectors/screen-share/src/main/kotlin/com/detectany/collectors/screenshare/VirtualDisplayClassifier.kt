package com.detectany.collectors.screenshare

import com.detectany.core.model.CollectorId.C12_SCREEN_SHARE
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

/** V2 calibration: a matching name describes a tool signature, never the owner. */
internal object VirtualDisplayClassifier {
    const val CALIBRATION_VERSION = 2
    const val MAX_DISPLAYS = 32
    const val MAX_ROUTES = 64
    fun routeLimitExceeded(size: Int) = size > MAX_ROUTES
    private val simulated = Regex("""Overlay #\d+""")
    fun matchesTool(name: String?) = name.equals("scrcpy", ignoreCase = true)

    enum class Route { DEFAULT, AVAILABLE, SELECTED, REMOTE, UNAVAILABLE, UNKNOWN, TRUNCATED }
    data class Video(val route: Route, val presentation: Int? = null, val identity: Any? = null)
    data class Panel(val id: Int, val name: String?, val knownExternal: Boolean = false)
    data class Frame(val panels: List<Panel>?, val self: Int?, val video: Video, val truncated: Boolean = false)

    fun compare(before: Frame, after: Frame): Pair<Map<String, String>, List<Finding>> {
        val panels = after.panels
        val truncated = before.truncated || after.truncated || maxOf(
            before.panels?.size ?: 0, panels?.size ?: 0,
        ) > MAX_DISPLAYS
        val displays = when {
            truncated -> Access.TRUNCATED
            panels == null || before.panels == null -> Access.UNAVAILABLE
            panels.isEmpty() || panels != before.panels || panels.distinctBy { it.id }.size != panels.size -> Access.UNKNOWN
            else -> Access.COMPLETE
        }
        val video = if (before.video == after.video) after.video else Video(Route.UNKNOWN)
        val reliable = video.route in setOf(Route.DEFAULT, Route.AVAILABLE, Route.SELECTED, Route.REMOTE)
        val valid = displays == Access.COMPLETE
        val self = panels?.singleOrNull { it.id == after.self }?.takeIf { valid && before.self == after.self }
        val association = when {
            !valid || !reliable -> "UNKNOWN"
            video.presentation == null -> "NONE"
            panels.orEmpty().none { it.id == video.presentation } -> "UNKNOWN"
            video.presentation == self?.id -> "SELF"
            else -> "OTHER"
        }
        val meta = mutableMapOf(
            "screen.route" to video.route.name, "screen.association" to association,
            "screen.display" to displays.name,
            "screen.location" to when (self?.id) { null -> "UNKNOWN"; 0 -> "DEFAULT"; else -> "SECONDARY" },
        )
        if (valid) {
            meta["screen.displays"] = panels.orEmpty().count { it.id != 0 }.toString()
            meta["screen.simulated"] = panels.orEmpty().count { it.id != 0 && simulated.matches(it.name.orEmpty()) }.toString()
            meta["screen.toolDisplays"] = panels.orEmpty().count { it.id != 0 && matchesTool(it.name) }.toString()
        }
        meta["screen.selfTool"] = (self != null && !self.knownExternal && matchesTool(self.name)).toString()
        val match = self != null && self.id != 0 && !self.knownExternal &&
            matchesTool(self.name) && association in setOf("NONE", "OTHER")
        return meta to if (match) listOf(
            Finding(
                "screenshare.virtual_display_posture", C12_SCREEN_SHARE, Confidence.C, Finding.Category.SCREEN_SHARE,
                "scrcpy", "The app's secondary display matches a calibrated tool name. Ownership is unknown.",
                mapOf("basis" to "SELF_TOOL_NAME", "calibrationV" to CALIBRATION_VERSION.toString()),
            ),
        ) else emptyList()
    }
}
