package com.detectany.core.engine

import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.Confidence.*
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import java.util.concurrent.Executors

/** SC-FR-002。固定 L2 样本：旧版、冻结的仅去重对照、新版真实生产评分。 */
class ScorePolicyReplayTest {
    private val model = ScoreModel()
    private val magisk = Finding("app.magisk", C5_APP_FINGERPRINT, B, ROOT_USERSPACE, "magisk", "")
    private val path = Finding("path.debug_ramdisk.magisk", C1_PATH, C, ROOT_USERSPACE, "magisk", "")
    private val ksu = Finding("app.ksu", C5_APP_FINGERPRINT, B, ROOT_KERNEL, "ksu", "")
    private val call = Finding("behavior.ksu_supercall", C8_BEHAVIOR, B, ROOT_KERNEL, "ksu", "")
    private val sim = Finding("sim.all_absent", C11_BEHAVIORAL, C, SIM_ANOMALY, null, "")
    private val screen = Finding("screenshare.virtual_display_shell_control", C12_SCREEN_SHARE, B, SCREEN_SHARE, "scrcpy", "")
    private val adb = Finding("screenshare.adb_enabled", C12_SCREEN_SHARE, C, REMOTE_CONTROL, null, "")

    private data class Case(
        val name: String,
        val input: List<Finding>,
        val weights: Map<String, Int>,
        val current: Int,
        val dedup: Int,
        val candidate: Int,
        val reason: String,
        val uniqueWeights: Map<String, Int> = weights,
        val conflict: Boolean = false,
        val subsystemCount: Int = 0,
    )

    private val combinations = listOf(
        Case("重复 B", listOf(magisk, magisk), mapOf("magisk" to 30), 50, 6, 6,
            "重复 B 计为两条", mapOf("magisk" to 15)),
        Case("重复 SIM", List(3) { sim }, mapOf("SIM_ANOMALY" to 15), 50, 4, 4,
            "重复 C 达到清单条数", mapOf("SIM_ANOMALY" to 5), subsystemCount = 1),
        Case("同域双 B", listOf(ksu, call), mapOf("ksu" to 30), 50, 50, 10,
            "不同来源仍指向同一框架"),
        Case("同域 B+C", listOf(magisk, path), mapOf("magisk" to 20), 50, 50, 8,
            "同域弱证据不能提供第二个 B"),
        Case("跨域双 B", listOf(ksu, magisk), mapOf("ksu" to 15, "magisk" to 15), 50, 50, 50,
            "同一采集器的两个不同框架"),
        Case("跨域 B+C", listOf(ksu, path), mapOf("ksu" to 15, "magisk" to 5), 12, 12, 12,
            "只有一个 B"),
        Case("C12 复合 B", listOf(screen, adb), mapOf("scrcpy" to 15, "REMOTE_CONTROL" to 5), 12, 12, 12,
            "ADB 姿态与复合 B 不同域"),
        Case("同 ID 异源", listOf(ksu, ksu.copy(collector = C8_BEHAVIOR, framework = "other")),
            mapOf("ksu" to 15, "other" to 15), 50, 50, 14, "来源冲突不能作为两个独立 ID", conflict = true),
        Case("同 ID 异级", listOf(ksu, ksu.copy(confidence = C)), mapOf("ksu" to 20), 50, 50, 8,
            "等级冲突保留两条观测", conflict = true),
        Case("单 A", listOf(call.copy(ruleId = "fixture.strong", confidence = A)), mapOf("ksu" to 40),
            50, 50, 50, "单 A 独立定性"),
    )

    private val battery = Finding("battery.framework_only", C11_BEHAVIORAL, C, VIRTUAL_ENV, null, "")
    private val cold = battery.copy(ruleId = "battery.zero_temperature")
    private val noVoltage = battery.copy(ruleId = "battery.level_without_voltage")
    private val sensors = Finding("emulator.sensors_absent", C10_VIRTUAL_ENV, C, EMULATOR, null, "")
    private val rhythm = sensors.copy(ruleId = "emulator.sensor_constant", confidence = B)
    private val noPhone = sensors.copy(ruleId = "emulator.no_telephony")
    private val cloud = listOf(
        Case("三项电池", listOf(battery, cold, noVoltage), mapOf("VIRTUAL_ENV" to 15),
            50, 50, 6, "同一子系统的三项异常", subsystemCount = 1),
        Case("SIM 和两项电池", listOf(sim, battery, cold), mapOf("SIM_ANOMALY" to 5, "VIRTUAL_ENV" to 10),
            50, 50, 10, "缺少传感器证据", subsystemCount = 2),
        Case("三类独立 C", listOf(sim, battery, sensors),
            mapOf("SIM_ANOMALY" to 5, "VIRTUAL_ENV" to 5, "EMULATOR" to 5),
            50, 50, 50, "三类齐全", subsystemCount = 3),
        Case("传感器节律 B", listOf(sim, battery, rhythm),
            mapOf("SIM_ANOMALY" to 5, "VIRTUAL_ENV" to 5, "EMULATOR" to 15),
            16, 16, 16, "节律异常不代表传感器缺失", subsystemCount = 2),
        Case("无电话硬件", listOf(noPhone, sensors, noVoltage), mapOf("EMULATOR" to 10, "VIRTUAL_ENV" to 5),
            10, 10, 10, "无电话硬件不等同于 SIM 缺席", subsystemCount = 2),
    )

    private fun cloudSubsystems(input: List<Finding>) = input.filter { it.confidence == C }.mapNotNull {
        when (it.ruleId) {
            sim.ruleId -> "SIM"
            battery.ruleId, cold.ruleId, noVoltage.ruleId -> "battery"
            sensors.ruleId -> "sensors"
            else -> null
        }
    }.toSortedSet()

    // 仅输出固定样本中声明的 ID 和域；来自输入的动态名称不写入测试报告。
    private val cases = combinations + cloud
    private val knownIds = cases.flatMap { it.input }.map { it.ruleId }.toSet()
    private val knownDomains = cases.flatMap { it.weights.keys }.toSet()

    private fun Map<String, Int>.summary() = entries.map { (domain, weight) ->
        "${domain.takeIf { it in knownDomains } ?: "<domain>"}=$weight"
    }.sorted()

    private fun replay(case: Case, input: List<Finding> = case.input): String {
        val original = input.toList()
        val unique = input.distinctBy { it.copy(detail = "", raw = emptyMap()) }
        val conflict = unique.groupBy { it.ruleId }.any { it.value.size > 1 }
        assertEquals(case.conflict, conflict, case.name)
        val production = model.score(input, emptyList())
        assertTrue(original == input, case.name)
        assertEquals(case.input.size, input.size, case.name)
        assertEquals(case.uniqueWeights, production.frameworkScores, case.name)
        assertEquals(original.map { it.ruleId }.distinct(), production.evidenceVector, case.name)
        assertEquals(original.map { it.category }.toSet(), production.categories, case.name)
        assertEquals(false, production.antiDetectPresent, case.name)
        val subsystems = cloudSubsystems(unique)
        assertEquals(case.subsystemCount, subsystems.size, case.name)
        val results = listOf(
            case.current to (case.current >= 50),
            case.dedup to (case.dedup >= 50),
            production.riskScore to production.conclusive,
        )
        val expected = listOf(case.current, case.dedup, case.candidate).map { it to (it >= 50) }
        assertEquals(expected, results, case.name)
        val sources = input.map {
            val id = it.ruleId.takeIf(knownIds::contains) ?: "<id>"
            val framework = it.framework?.takeIf(knownDomains::contains) ?: "-"
            "${it.collector}/$id/${it.confidence}/${it.category}/$framework"
        }.sorted()
        return "L2/no-rules ${case.name} $sources count=${input.size}->${unique.size} conflict=$conflict " +
            "base=${case.weights.summary()}->${case.uniqueWeights.summary()} bonus=0 " +
            "subsystems=$subsystems legacy/dedup/production=$results ${case.reason}"
    }

    @Test fun repeatAndPermuteAllFixtures() {
        // 样本至多三条。循环移位和逆序覆盖其全部排列。
        for (case in cases) {
            val expected = replay(case)
            assertEquals(expected, replay(case))
            for (offset in case.input.indices) {
                val rotated = case.input.drop(offset) + case.input.take(offset)
                assertEquals(expected, replay(case, rotated))
                assertEquals(expected, replay(case, rotated.reversed()))
            }
        }
    }

    @Test fun dynamicFieldsStayOutOfReplayAndDoNotSplitDuplicates() {
        val marker = "PRIVATE_FIXTURE"
        val input = List(2) { i ->
            magisk.copy(
                ruleId = "automation.unknown.$marker",
                framework = "framework.$marker",
                detail = "/private/$marker/$i",
                raw = mapOf("serial" to "$marker-$i"),
            )
        }
        val case = Case("脱敏", input, mapOf("framework.$marker" to 30), 50, 6, 6,
            "仅详情和原始数据不同", mapOf("framework.$marker" to 15))
        val text = replay(case)
        assertFalse(marker in text)
        assertFalse("/private/" in text)
        assertTrue("count=2->1" in text && "<id>" in text && "<domain>" in text)
    }

    @Test fun compareCloudSubsystems() {
        cloud.forEach { println(replay(it)) }
    }

    @Test fun compareEvidenceCombinations() {
        combinations.forEach { println(replay(it)) }
    }

    @Test fun concurrentScansDoNotShareEvidence() {
        val pool = Executors.newFixedThreadPool(2)
        try {
            val first = pool.submit<ScanVerdict> { model.score(listOf(ksu), emptyList()) }
            val second = pool.submit<ScanVerdict> { model.score(listOf(magisk), emptyList()) }
            assertFalse(first.get().conclusive)
            assertFalse(second.get().conclusive)
        } finally {
            pool.shutdownNow()
        }
    }
}
