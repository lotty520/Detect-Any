package com.detectany.core.engine

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Verify verdict conditions and anti-detection weights.
 */
class ScoreModelTest {

    private fun f(ruleId: String, c: Confidence, fw: String? = null, cat: Finding.Category = Finding.Category.ROOT_KERNEL) =
        Finding(ruleId, CollectorId.C8_BEHAVIOR, c, cat, fw, "test", emptyMap())

    private val model = ScoreModel()

    @Test fun correctedMountInputsRetainIndependentVerdicts() {
        val rules = com.detectany.core.rules.RulesEngine(com.detectany.core.rules.BundledRuleSet.ruleSet)
        fun score(vararg rows: Finding) = model.score(rows.toList(), rules.evaluate(rows.toList()))
        val weak = Finding("mount.overlay.1", CollectorId.C2_MOUNT, Confidence.C,
            Finding.Category.ROOT_USERSPACE, null, "")
        val module = weak.copy(confidence = Confidence.B)
        val conflict = weak.copy(ruleId = "mount.fstype_cross.1", confidence = Confidence.B,
            category = Finding.Category.ROOT_KERNEL)
        assertEquals(50, score(module, conflict).riskScore)
        assertTrue(score(module, conflict).conclusive)
        assertEquals(4, score(weak).riskScore)
        assertEquals(6, score(module).riskScore)
        assertEquals(14, score(conflict).riskScore)
        assertEquals(listOf(weak.ruleId), score(weak).evidenceVector)
        assertTrue(score(weak, f("fixture.strong", Confidence.A)).conclusive)
        assertTrue(score(weak, conflict, f("fixture.second", Confidence.B, "independent")).conclusive)
    }

    @Test fun sharedModuleAttributionPreservesExistingVerdictsAndBonuses() {
        val rules = com.detectany.core.rules.RulesEngine(com.detectany.core.rules.BundledRuleSet.ruleSet)
        fun score(rows: List<Finding>) = model.score(rows, rules.evaluate(rows))
        fun overlay(point: String, confidence: Confidence) = Finding(
            "mount.overlay.${point.hashCode().toUInt()}", CollectorId.C2_MOUNT, confidence,
            Finding.Category.ROOT_USERSPACE, null, "fixture",
            mapOf("fstype" to "overlay", "mountPoint" to point),
        )
        val named = f("behavior.ksu_supercall", Confidence.B, "ksu")
        val context = listOf(named, f("behavior.apatch_supercall", Confidence.B, "apatch"),
            overlay("/system/etc", Confidence.B), f("fixture.strong", Confidence.A),
            f("fixture.weak", Confidence.C, "ksu"))
        for (grade in listOf(Confidence.B, Confidence.C)) {
            val shared = overlay("/data/ADB/modules/demo", grade)
            val old = shared.copy(framework = "ksu")
            for (mask in 0 until (1 shl context.size)) {
                val other = context.filterIndexed { i, _ -> mask and (1 shl i) != 0 }
                for (reverse in listOf(false, true)) {
                    fun replay(row: Finding): ScanVerdict {
                        val inputs = other + row + row.copy(detail = "repeat")
                        return score(if (reverse) inputs.reversed() else inputs)
                    }
                    val before = replay(old)
                    val after = replay(shared)
                    val expected = score(other).frameworkScores + ("OVERLAY_MOUNT" to if (grade == Confidence.B) 15 else 5)
                    assertEquals(before.copy(frameworkScores = expected), after, "mask=$mask grade=$grade")
                }
            }
            val withKsu = score(listOf(shared, named))
            assertFalse(withKsu.conclusive)
            assertEquals(29, withKsu.frameworkScores["ksu"])
        }
    }

    @Test fun suRulesScoreOnceAndCannotConfirmRoot() {
        val engine = com.detectany.core.rules.RulesEngine(com.detectany.core.rules.BundledRuleSet.ruleSet)
        val hit = Finding("path.su.one", CollectorId.C1_PATH, Confidence.C, Finding.Category.ROOT_USERSPACE, null, "")
        val other = hit.copy(ruleId = "path.su.two")
        for (items in listOf(listOf(hit), listOf(hit, hit), listOf(hit, other, hit))) {
            val rules = engine.evaluate(items)
            assertEquals("rule.su_binary", rules.single().rule.id)
            val verdict = model.score(items, rules)
            assertEquals(8 + items.distinct().size * 5, verdict.frameworkScores["ROOT_USERSPACE"])
            assertFalse(verdict.conclusive)
        }
    }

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
        // SC-FR-005: Two different rule IDs in the same framework still share one domain.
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
        // Root manager and injection evidence represent independent domains.
        val v = model.score(
            listOf(
                Finding("app.apatch", CollectorId.C5_APP_FINGERPRINT, Confidence.B, Finding.Category.ROOT_KERNEL, "apatch", "t", emptyMap()),
                Finding("app.zygiskdetect", CollectorId.C5_APP_FINGERPRINT, Confidence.B, Finding.Category.ZYGISK, "zygiskdetect", "t", emptyMap()),
            ),
            emptyList(),
        )
        assertTrue(v.conclusive, "Two independent B findings on the rooted device should be conclusive")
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
        // Combine SIM, battery and sensor evidence.
        val findings = listOf(
            f("sim.all_absent", Confidence.C, cat = Finding.Category.SIM_ANOMALY),
            f("battery.framework_only", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
            f("battery.zero_temperature", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
        )
        val v = ScoreModel().score(findings, emptyList())
        assertFalse(v.conclusive, "SIM and battery findings lack sensor evidence")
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
        // Tablets can lack sensors and voltage readings.
        val findings = listOf(
            f("emulator.sensors_absent", Confidence.C, cat = Finding.Category.EMULATOR),
            f("battery.level_without_voltage", Confidence.C, cat = Finding.Category.VIRTUAL_ENV),
            f("emulator.no_telephony", Confidence.C, cat = Finding.Category.EMULATOR), // Outside the designated set.
        )
        val v = ScoreModel().score(findings, emptyList())
        assertFalse(v.conclusive, "Two listed signals cannot establish the verdict")
    }

}
