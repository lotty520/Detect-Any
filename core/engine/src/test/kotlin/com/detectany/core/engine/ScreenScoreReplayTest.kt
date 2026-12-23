package com.detectany.core.engine

import com.detectany.core.model.CollectorId.C12_SCREEN_SHARE
import com.detectany.core.model.Confidence
import com.detectany.core.model.Confidence.*
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlin.test.Test
import kotlin.test.assertEquals

class ScreenScoreReplayTest {
    private val rules = RulesEngine(BundledRuleSet.ruleSet)
    private fun signal(id: String, grade: Confidence, category: Finding.Category = SCREEN_SHARE, tool: String? = null) =
        Finding("screenshare.$id", C12_SCREEN_SHARE, grade, category, tool, "fixture")

    private fun checkScore(score: Int, conclusive: Boolean, vararg signals: Finding) {
        val app = signal("remote_desktop.fixture", B, REMOTE_CONTROL, "fixture")
        for (case in listOf(signals.toList(), signals.toList() + app, signals.toList() + signals.toList())) {
            val input = case.filterNot { it.isAppListEvidence }
            val result = ScoreModel().score(input, rules.evaluate(input))
            assertEquals(score, result.riskScore, result.evidenceVector.toString())
            assertEquals(conclusive, result.conclusive)
        }
    }

    @Test fun historicalAndObservationOnly() {
        val rec = signal("recording_active", B)
        val virtual = signal("virtual_input", B, AUTOMATION)
        checkScore(8, false, signal("virtual_display_observed", C))
        checkScore(14, false, signal("virtual_display_shell_control", B, tool = "scrcpy"))
        checkScore(50, true, signal("scrcpy_socket", A, tool = "scrcpy"))
        checkScore(50, true, signal("scrcpy_hid", A, REMOTE_CONTROL, "scrcpy"))
        checkScore(10, false, rec)
        checkScore(14, false, virtual)
        checkScore(50, true, rec, virtual)
        checkScore(0, false) // No findings for unapproved candidates, routes or device presence.
        checkScore(8, false, rec.copy(confidence = C))
    }

    @Test fun syntheticOnlyAcrossIncompatiblePlatforms() {
        val socket = signal("scrcpy_socket", C, tool = "scrcpy")
        val input = signal("control_pointer", C, REMOTE_CONTROL, "scrcpy")
        val display = signal("virtual_display_posture", C, tool = "scrcpy")
        listOf(socket, input, display).forEach { checkScore(10, false, it) }
        checkScore(16, false, socket, signal("recording_active", C), input, display)
    }
}
