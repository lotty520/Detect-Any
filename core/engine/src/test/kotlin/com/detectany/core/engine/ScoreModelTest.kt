package com.detectany.core.engine

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 任务 4.4 验证：判定权限矩阵（单 B 不定性、强单条定性、C 仅加权、anti_detect 权重更高）。
 */
class ScoreModelTest {

    private fun f(ruleId: String, c: Confidence, fw: String? = null, cat: Finding.Category = Finding.Category.ROOT_KERNEL) =
        Finding(ruleId, CollectorId.C8_BEHAVIOR, c, cat, fw, "test", emptyMap())

    private val model = ScoreModel()

    @Test
    fun singleBIsNotConclusive() {
        val v = model.score(listOf(f("behavior.ksu_supercall", Confidence.B, "ksu")), emptyList())
        assertFalse(v.conclusive)
        assertTrue(v.riskScore < 50)
    }

    @Test
    fun singleAIsConclusive() {
        val v = model.score(listOf(f("behavior.triple_diff", Confidence.A, null, Finding.Category.HOOK)), emptyList())
        assertTrue(v.conclusive)
        assertTrue(v.riskScore >= 50)
        assertEquals(listOf("behavior.triple_diff"), v.evidenceVector)
    }

    @Test
    fun twoBInSameFrameworkDoNotResonate() {
        val v = model.score(
            listOf(
                f("behavior.ksu_supercall", Confidence.B, "ksu"),
                f("app.ksu", Confidence.B, "ksu"),
            ),
            emptyList(),
        )
        assertFalse(v.conclusive)
        assertEquals(10, v.riskScore)
        assertTrue(v.frameworkScores.containsKey("ksu"))
    }

    @Test
    fun bPlusCInSameFrameworkDoesNotResonate() {
        val v = model.score(
            listOf(
                f("app.magisk", Confidence.B, "magisk"),
                f("path.debug_ramdisk.magisk", Confidence.C, "magisk"),
            ),
            emptyList(),
        )
        assertFalse(v.conclusive)
        assertEquals(8, v.riskScore)
    }

    @Test
    fun cOnlyNeverConclusive() {
        val v = model.score(
            (0 until 5).map { f("path.su.$it", Confidence.C, null) },
            emptyList(),
        )
        assertFalse(v.conclusive)
        assertTrue(v.riskScore < 50)
    }

    @Test
    fun crossDomainTwoBsResonate() {
        // SC-FR-005：不同 ruleId、不同框架域的双 B 定性。
        val v = model.score(
            listOf(
                f("behavior.ksu_supercall", Confidence.B, "ksu"),
                f("app.magisk", Confidence.B, "magisk"),
            ),
            emptyList(),
        )
        assertTrue(v.conclusive)
    }

    @Test
    fun rootedDeviceManagerPlusToolIsConclusive() {
        // 真机实证形态：root 管理器内容指纹(B, ROOT_KERNEL) + zygisk 工具(B, ZYGISK)
        val v = model.score(
            listOf(
                Finding("app.apatch", CollectorId.C5_APP_FINGERPRINT, Confidence.B, Finding.Category.ROOT_KERNEL, "apatch", "t", emptyMap()),
                Finding("app.zygiskdetect", CollectorId.C5_APP_FINGERPRINT, Confidence.B, Finding.Category.ZYGISK, "zygiskdetect", "t", emptyMap()),
            ),
            emptyList(),
        )
        assertTrue(v.conclusive, "rooted 设备双 B 必须定性")
        assertTrue(v.riskScore >= 50)
    }

    @Test fun sameRuleIdCannotFormIndependentBPair() {
        val v = model.score(listOf(
            Finding("app.ksu", CollectorId.C5_APP_FINGERPRINT, Confidence.B, Finding.Category.ROOT_KERNEL, "ksu", "one"),
            Finding("app.ksu", CollectorId.C8_BEHAVIOR, Confidence.B, Finding.Category.ROOT_KERNEL, "other", "two"),
        ), emptyList())
        assertFalse(v.conclusive)
        assertEquals(14, v.riskScore)
        assertEquals(listOf("app.ksu"), v.evidenceVector)
    }

    @Test fun sameIdDifferentConfidenceKeepsBothWeightsButCannotResonate() {
        val v = model.score(listOf(
            f("app.ksu", Confidence.B, "ksu"),
            f("app.ksu", Confidence.C, "other"),
        ), emptyList())
        assertFalse(v.conclusive)
        assertEquals(12, v.riskScore)
        assertEquals(listOf("app.ksu"), v.evidenceVector)
    }

    @Test fun blankFrameworksUseTypedCategoryDomains() {
        val sameCategory = model.score(listOf(
            f("fixture.one", Confidence.B, null, Finding.Category.ROOT_KERNEL),
            f("fixture.two", Confidence.B, "  ", Finding.Category.ROOT_KERNEL),
        ), emptyList())
        assertFalse(sameCategory.conclusive)
        val frameworkAndSameNamedCategory = model.score(listOf(
            f("fixture.framework", Confidence.B, "ROOT_KERNEL", Finding.Category.HOOK),
            f("fixture.category", Confidence.B, null, Finding.Category.ROOT_KERNEL),
        ), emptyList())
        assertTrue(frameworkAndSameNamedCategory.conclusive)
    }

    @Test fun duplicateFiveTupleCountsOnceButRetainsIndependentDifferentRuleBonuses() {
        val original = f("app.magisk", Confidence.B, "magisk", Finding.Category.ROOT_USERSPACE)
        val duplicate = original.copy(detail = "different", raw = mapOf("n" to "2"))
        val rule = com.detectany.core.rules.RuleHit(
            rule = com.detectany.core.rules.RuleSet.RuleDef("rule.magisk", framework = "magisk", matchRuleIdPrefixes = listOf("app.magisk"), weight = 12),
            matchedFindingRuleIds = listOf("app.magisk"),
        )
        val v = model.score(listOf(original, duplicate), listOf(rule, rule))
        assertEquals(27, v.frameworkScores["magisk"])
        assertEquals(10, v.riskScore)
        assertFalse(v.conclusive)
        assertEquals(listOf("app.magisk"), v.evidenceVector)
    }

    @Test fun differentRuleIdsAddTheirOwnBonusesAndRepeatedRuleAddsOnce() {
        fun hit(id: String, weight: Int, findingId: String) = com.detectany.core.rules.RuleHit(
            rule = com.detectany.core.rules.RuleSet.RuleDef(id, framework = "ksu", matchRuleIdPrefixes = listOf(findingId), weight = weight),
            matchedFindingRuleIds = listOf(findingId),
        )
        val input = listOf(f("path.ksu.one", Confidence.C, "ksu"), f("path.ksu.two", Confidence.C, "ksu"))
        val v = model.score(input, listOf(hit("rule.one", 3, input[0].ruleId), hit("rule.one", 3, input[0].ruleId), hit("rule.two", 4, input[1].ruleId)))
        assertEquals(17, v.frameworkScores["ksu"]) // 2 × C5 + rule.one 3 + rule.two 4
        assertFalse(v.conclusive)
    }

    @Test
    fun antiDetectWeightsHigherThanPlainRoot() {
        val plain = model.score(listOf(f("x", Confidence.B, "magisk")), emptyList())
        val anti = model.score(listOf(f("mount.too_clean", Confidence.B, null, Finding.Category.ANTI_DETECT_PRESENT)), emptyList())
        assertTrue(anti.riskScore >= plain.riskScore)
        assertTrue(anti.antiDetectPresent)
        assertFalse(plain.antiDetectPresent)
    }

    @Test
    fun cloudPhoneTripleCResonanceIsConclusive() {
        // 云手机形态：SIM 缺席 + 内核零供电 + 冰点温度（三个独立子系统 C 级合围）
        val findings = listOf(
            f("sim.all_absent", Confidence.C, cat = Finding.Category.SIM_ANOMALY),
            f("battery.framework_only", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
            f("battery.zero_temperature", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
        )
        val v = ScoreModel().score(findings, emptyList())
        assertFalse(v.conclusive, "SIM + 电池仍缺传感器子系统")
        assertEquals(10, v.riskScore)
    }

    @Test fun cloudPhoneRequiresAllThreeSubsystemsAndCConfidence() {
        val findings = listOf(
            f("sim.all_absent", Confidence.C, cat = Finding.Category.SIM_ANOMALY),
            f("battery.framework_only", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
            f("emulator.sensors_absent", Confidence.C, cat = Finding.Category.EMULATOR),
        )
        assertTrue(model.score(findings, emptyList()).conclusive)
        assertFalse(model.score(findings.map { if (it.ruleId == "emulator.sensors_absent") it.copy(confidence = Confidence.B) else it }, emptyList()).conclusive)
        assertTrue(model.score(findings, emptyList()).riskScore >= 50)
        for (batteryId in listOf("battery.framework_only", "battery.zero_temperature", "battery.level_without_voltage")) {
            val replaced = findings.map { if (it.category == Finding.Category.VIRTUAL_ENV) it.copy(ruleId = batteryId) else it }
            assertTrue(model.score(replaced, emptyList()).conclusive, batteryId)
        }
        val prefixOnly = findings.map { if (it.ruleId == "emulator.sensors_absent") it.copy(ruleId = "emulator.sensors_absent.extra") else it }
        assertFalse(model.score(prefixOnly, emptyList()).conclusive)
        val duplicateBattery = listOf(findings[0], findings[1], findings[1].copy(detail = "duplicate"), findings[2])
        assertTrue(model.score(duplicateBattery, emptyList()).conclusive)
    }

    @Test
    fun twoCloudSignalsNotConclusive() {
        // 廉价平板场景：无传感器 + 电压缺失 = 最多 2 项，不得定性
        val findings = listOf(
            f("emulator.sensors_absent", Confidence.C, cat = Finding.Category.EMULATOR),
            f("battery.level_without_voltage", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
            f("emulator.no_telephony", Confidence.C, cat = Finding.Category.EMULATOR), // 不在集合内
        )
        val v = ScoreModel().score(findings, emptyList())
        assertFalse(v.conclusive, "2 项集合内信号不得定性")
    }

}
