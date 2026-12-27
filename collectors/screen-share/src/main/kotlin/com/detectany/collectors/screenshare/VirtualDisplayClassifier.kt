package com.detectany.collectors.screenshare

import com.detectany.core.nativeplatform.views.screen.DisplayView
import com.detectany.core.model.CollectorId.C12_SCREEN_SHARE
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

/** V2 calibration: a matching name describes a tool signature, never the owner. */
internal object VirtualDisplayClassifier {
    const val CALIBRATION_VERSION = 2
    fun routeLimitExceeded(size: Int) = DisplayView.routeLimitExceeded(size)
    fun matchesTool(name: String?) = name.equals("scrcpy", ignoreCase = true)
    val view = DisplayView(::matchesTool)

    fun compare(before: DisplayView.Frame, after: DisplayView.Frame) = result(view.compare(before, after))

    fun result(meta: Map<String, String>): Pair<Map<String, String>, List<Finding>> {
        val match = meta["screen.location"] == "SECONDARY" && meta["screen.selfTool"] == "true" &&
            meta["screen.association"] in setOf("NONE", "OTHER")
        return meta to if (match) listOf(
            Finding(
                "screenshare.virtual_display_posture", C12_SCREEN_SHARE, Confidence.C, Finding.Category.SCREEN_SHARE,
                "scrcpy", "The app's secondary display matches a calibrated tool name. Ownership is unknown.",
                mapOf("basis" to "SELF_TOOL_NAME", "calibrationV" to CALIBRATION_VERSION.toString()),
            ),
        ) else emptyList()
    }
}
