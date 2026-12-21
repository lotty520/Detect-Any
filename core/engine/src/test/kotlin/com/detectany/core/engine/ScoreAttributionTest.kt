package com.detectany.core.engine

import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlin.test.Test
import kotlin.test.assertEquals

class ScoreAttributionTest {
    private fun replay(
        input: List<Finding>,
        base: Map<String, Int>,
        ruleId: String,
        bonus: Pair<String, Int>,
        total: Map<String, Int>,
        score: Int,
    ) {
        val rules = BundledRuleSet.ruleSet
        val hits = RulesEngine(rules).evaluate(input)
        val hit = hits.single()
        assertEquals(ruleId, hit.rule.id)
        assertEquals(input.map { it.ruleId }, hit.matchedFindingRuleIds)
        assertEquals(bonus.first, hit.rule.framework ?: hit.rule.category)
        assertEquals(bonus.second, hit.rule.weight)
        val model = ScoreModel()
        assertEquals(base, model.score(input, emptyList()).frameworkScores)
        val verdict = model.score(input, hits)
        assertEquals(total, verdict.frameworkScores)
        assertEquals(score, verdict.riskScore)
        assertEquals(false, verdict.conclusive)
        assertEquals(input.map { it.ruleId }, verdict.evidenceVector)
        assertEquals(input.map { it.category }.toSet(), verdict.categories)
        assertEquals(input.any { it.category == ANTI_DETECT_PRESENT }, verdict.antiDetectPresent)
        println("L2/bundled-v${rules.version} $ruleId base=$base bonus=$bonus total=$total score=$score conclusive=false")
    }

    @Test fun nextDoesNotAlsoReceiveKsuBonus() = replay(
        listOf(Finding("app.ksunext", C5_APP_FINGERPRINT, Confidence.B, ROOT_KERNEL, "ksunext", "")),
        mapOf("ksunext" to 15), "rule.ksunext", "ksunext" to 12, mapOf("ksunext" to 27), 10,
    )

    @Test fun twoPathsReceiveOneBonus() = replay(
        listOf("path.ksu.one", "path.ksu.two").map {
            Finding(it, C1_PATH, Confidence.C, ROOT_KERNEL, "ksu", "")
        },
        mapOf("ksu" to 10), "rule.ksu", "ksu" to 14, mapOf("ksu" to 24), 8,
    )

    @Test fun frameworkWinsTieButDoesNotMoveBaseWeight() = replay(
        listOf(Finding("mount.fstype_cross.fixture", C2_MOUNT, Confidence.B, ROOT_KERNEL, null, "")),
        mapOf("ROOT_KERNEL" to 15), "rule.susfs", "susfs" to 16, mapOf("ROOT_KERNEL" to 15, "susfs" to 16), 14,
    )

    @Test fun multiplierDoesNotApplyToRuleBonus() = replay(
        listOf(Finding("mount.too_clean", C2_MOUNT, Confidence.B, ANTI_DETECT_PRESENT, null, "")),
        mapOf("ANTI_DETECT_PRESENT" to 22), "rule.anti_detect", "ANTI_DETECT_PRESENT" to 16,
        mapOf("ANTI_DETECT_PRESENT" to 38), 12,
    )
}
