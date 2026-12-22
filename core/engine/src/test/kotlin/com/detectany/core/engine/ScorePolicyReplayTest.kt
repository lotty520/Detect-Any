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

/** SC-FR-002: Replay fixed L2 cases against the production scorer. */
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
        Case("Repeated B", listOf(magisk, magisk), mapOf("magisk" to 30), 50, 6, 6,
            "Duplicate B counted twice", mapOf("magisk" to 15)),
        Case("Repeated SIM", List(3) { sim }, mapOf("SIM_ANOMALY" to 15), 50, 4, 4,
            "Duplicate C reached the count threshold", mapOf("SIM_ANOMALY" to 5), subsystemCount = 1),
        Case("Two B findings in one domain", listOf(ksu, call), mapOf("ksu" to 30), 50, 50, 10,
            "Different sources identify the same framework"),
        Case("B and C in one domain", listOf(magisk, path), mapOf("magisk" to 20), 50, 50, 8,
            "Weak evidence in the same domain cannot supply a second B"),
        Case("Cross-domain B pair", listOf(ksu, magisk), mapOf("ksu" to 15, "magisk" to 15), 50, 50, 50,
            "One collector identifies two different frameworks"),
        Case("Cross-domain B and C", listOf(ksu, path), mapOf("ksu" to 15, "magisk" to 5), 12, 12, 12,
            "Only one B"),
        Case("C12 composite B", listOf(screen), mapOf("scrcpy" to 15), 6, 6, 6,
            "Debugging metadata supplies no second signal"),
        Case("Legacy C12 replay", listOf(screen, adb), mapOf("scrcpy" to 15, "REMOTE_CONTROL" to 5), 12, 12, 12,
            "Older scans included an additional debugging finding"),
        Case("Same ID across sources", listOf(ksu, ksu.copy(collector = C8_BEHAVIOR, framework = "other")),
            mapOf("ksu" to 15, "other" to 15), 50, 50, 14, "Different sources do not supply distinct IDs", conflict = true),
        Case("Same ID across grades", listOf(ksu, ksu.copy(confidence = C)), mapOf("ksu" to 20), 50, 50, 8,
            "Retain both observations when grades differ", conflict = true),
        Case("Single A", listOf(call.copy(ruleId = "fixture.strong", confidence = A)), mapOf("ksu" to 40),
            50, 50, 50, "One A is conclusive"),
    )

    private val battery = Finding("battery.framework_only", C11_BEHAVIORAL, C, VIRTUAL_ENV, null, "")
    private val cold = battery.copy(ruleId = "battery.zero_temperature")
    private val noVoltage = battery.copy(ruleId = "battery.level_without_voltage")
    private val sensors = Finding("emulator.sensors_absent", C10_VIRTUAL_ENV, C, EMULATOR, null, "")
    private val rhythm = sensors.copy(ruleId = "emulator.sensor_constant", confidence = B)
    private val noPhone = sensors.copy(ruleId = "emulator.no_telephony")
    private val cloud = listOf(
        Case("Three battery findings", listOf(battery, cold, noVoltage), mapOf("VIRTUAL_ENV" to 15),
            50, 50, 6, "Three anomalies in one subsystem", subsystemCount = 1),
        Case("SIM and two battery findings", listOf(sim, battery, cold), mapOf("SIM_ANOMALY" to 5, "VIRTUAL_ENV" to 10),
            50, 50, 10, "Missing sensor evidence", subsystemCount = 2),
        Case("Three independent C findings", listOf(sim, battery, sensors),
            mapOf("SIM_ANOMALY" to 5, "VIRTUAL_ENV" to 5, "EMULATOR" to 5),
            50, 50, 50, "All three subsystems are represented", subsystemCount = 3),
        Case("Sensor timing B", listOf(sim, battery, rhythm),
            mapOf("SIM_ANOMALY" to 5, "VIRTUAL_ENV" to 5, "EMULATOR" to 15),
            16, 16, 16, "Irregular timing does not imply absent sensors", subsystemCount = 2),
        Case("No telephony hardware", listOf(noPhone, sensors, noVoltage), mapOf("EMULATOR" to 10, "VIRTUAL_ENV" to 5),
            10, 10, 10, "Missing hardware does not imply an absent SIM", subsystemCount = 2),
    )

    private fun cloudSubsystems(input: List<Finding>) = input.filter { it.confidence == C }.mapNotNull {
        when (it.ruleId) {
            sim.ruleId -> "SIM"
            battery.ruleId, cold.ruleId, noVoltage.ruleId -> "battery"
            sensors.ruleId -> "sensors"
            else -> null
        }
    }.toSortedSet()

    // Limit test output to declared IDs and grades. Omit dynamic identifiers.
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
        // Rotations and reversal cover permutations for up to three observations.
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
        val case = Case("Redaction", input, mapOf("framework.$marker" to 30), 50, 6, 6,
            "Only details and raw data differ", mapOf("framework.$marker" to 15))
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
