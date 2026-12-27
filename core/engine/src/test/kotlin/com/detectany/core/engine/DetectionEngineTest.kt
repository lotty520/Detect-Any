package com.detectany.core.engine

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Verify rule evaluation, scheduling and representative framework observations. */
class DetectionEngineTest {

    private class FixedCollector(
        override val id: CollectorId,
        private val result: CollectorResult,
    ) : Collector {
        override fun collect(input: ScanInput): CollectorResult = result
    }

    private class ThrowingCollector(override val id: CollectorId) : Collector {
        override fun collect(input: ScanInput): CollectorResult = error("collector exploded")
    }

    private fun finding(ruleId: String, c: Confidence, fw: String? = null, cat: Finding.Category = Finding.Category.ROOT_KERNEL) =
        Finding(ruleId, CollectorId.C8_BEHAVIOR, c, cat, fw, "replay", emptyMap())

    private fun engine(vararg collectors: Collector): DetectionEngine =
        DetectionEngine(collectors.toList(), RulesEngine(BundledRuleSet.ruleSet))

    private val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    @Test fun timingsArePerScanAndIncludeBlockedCollectors() {
        val id = CollectorId.C3_PROPERTY
        val engine = engine(FixedCollector(id, CollectorResult(id, CollectorResult.Status.OK)),
            ThrowingCollector(CollectorId.C1_PATH))
        try {
            val timings = DetectionEngine.Timings()
            val measured = engine.scan(input, ScanTier.L2, emptyList(), timings)
            val unmeasured = engine.scan(input)
            assertEquals(2, timings.completed)
            assertTrue(timings.maxQueueNs >= 0 && timings.maxExecutionNs >= 0)
            assertEquals(unmeasured.coverage.state, measured.coverage.state)
            assertEquals(unmeasured.degradedCollectors, measured.degradedCollectors)
            assertEquals(unmeasured.verdict, measured.verdict)
        } finally {
            engine.shutdown()
        }
    }

    @Test
    fun platformExceptionRequiresValidPartialCountsAndNoFailures() {
        val id = CollectorId.C1_PATH
        fun coverage(counts: PathCoverage, meta: Map<String, String> = counts.toMeta()) =
            ScanCoverage.summarize(setOf(id), listOf(id), listOf(CollectorResult(id, counts.status, meta = meta)))
        val good = PathCoverage(0, 17, 16, 0)
        val limited = coverage(good)
        assertEquals(ScanCoverage.State.LIMITED, limited.state)
        assertEquals(ScanCoverage.Reason.PLATFORM_LIMIT, limited.collectors.single().reason)
        assertEquals(good, limited.collectors.single().paths)
        assertEquals(ScanCoverage.State.INCOMPLETE, coverage(PathCoverage(0, 0, 16, 0)).state)
        assertEquals(ScanCoverage.Reason.DEGRADED, coverage(good.copy(failed = 1)).collectors.single().reason)
        for (bad in listOf("failed" to "-1", "absent" to "NaN", "probed" to "0", "present" to "2147483647")) {
            val row = coverage(good, good.toMeta() + bad).collectors.single()
            assertEquals(ScanCoverage.Reason.DEGRADED, row.reason)
            assertEquals(null, row.paths)
        }
    }

    @Test
    fun coverageDistinguishesGatesFromFailures() {
        fun snapshot(id: CollectorId, status: CollectorResult.Status, gate: String = "ALLOWED") =
            ScanCoverage.summarize(setOf(id), listOf(id), listOf(CollectorResult(id, status, meta = mapOf("unixGate" to gate))))
        val c4 = CollectorId.C4_ENDPOINT
        assertEquals(ScanCoverage.State.COMPLETE, snapshot(c4, CollectorResult.Status.OK).state)
        val gated = snapshot(c4, CollectorResult.Status.DEGRADED, "BLOCKED")
        assertEquals(ScanCoverage.State.LIMITED, gated.state)
        assertEquals(ScanCoverage.Reason.PLATFORM_LIMIT, gated.collectors.single().reason)
        for (id in listOf(c4, CollectorId.C13_ATTESTATION)) {
            val partial = snapshot(id, CollectorResult.Status.DEGRADED)
            assertEquals(ScanCoverage.Reason.DEGRADED, partial.collectors.single().reason)
        }
        val results = listOf(CollectorResult(c4, CollectorResult.Status.DEGRADED),
            CollectorResult(CollectorId.C6_MEMORY_MAP, CollectorResult.Status.BLOCKED))
        val ids = results.map { it.collector }
        assertEquals(ScanCoverage.State.INCOMPLETE, ScanCoverage.summarize(ids.toSet(), ids, results).state)
    }

    @Test
    fun missingDuplicateUnexpectedAndSwappedResultsNeverComplete() {
        val path = CollectorId.C1_PATH
        val mount = CollectorId.C2_MOUNT
        fun check(plan: Set<CollectorId>, scheduled: List<CollectorId>, returned: List<CollectorId> = scheduled): ScanCoverage {
            val coverage = ScanCoverage.summarize(plan, scheduled, returned.map { CollectorResult(it, CollectorResult.Status.OK) })
            assertEquals(ScanCoverage.State.INCOMPLETE, coverage.state)
            return coverage
        }
        assertTrue(!check(emptySet(), emptyList()).planValid)
        assertTrue(!check(setOf(path), listOf(path, mount)).planValid)
        assertEquals(ScanCoverage.Status.MISSING, check(setOf(path), emptyList()).collectors.single().status)
        assertEquals(ScanCoverage.Status.INVALID, check(setOf(path), listOf(path, path)).collectors.single().status)
        assertTrue(check(setOf(path, mount), listOf(path, mount), listOf(mount, path))
            .collectors.all { it.status == ScanCoverage.Status.INVALID })
    }

    // Rule evaluation.

    @Test
    fun rulePrefixMatching() {
        val hits = RulesEngine(BundledRuleSet.ruleSet).evaluate(
            listOf(
                finding("app.ksu", Confidence.B, "ksu"),
                finding("behavior.ksu_supercall", Confidence.B, "ksu"),
                finding("unrelated_rule_id", Confidence.C),
            ),
        )
        assertTrue(hits.any { it.rule.id == "rule.ksu" && it.matchedFindingRuleIds.size == 2 })
        assertTrue(hits.none { it.matchedFindingRuleIds.contains("unrelated_rule_id") })
    }

    // Engine scheduling.

    @Test
    fun l1RunsOnlyFastCollectors() {
        val slow = FixedCollector(
            CollectorId.C8_BEHAVIOR,
            CollectorResult(CollectorId.C8_BEHAVIOR, CollectorResult.Status.OK, listOf(finding("behavior.ksu_supercall", Confidence.B, "ksu"))),
        )
        val fast = FixedCollector(CollectorId.C1_PATH, CollectorResult(CollectorId.C1_PATH, CollectorResult.Status.OK))
        val report = engine(slow, fast).scan(input, ScanTier.L1)
        assertEquals(listOf(CollectorId.C1_PATH), report.collectorResults.map { it.collector })
    }

    @Test
    fun throwingCollectorDoesNotAbortScan() {
        val ok = FixedCollector(CollectorId.C1_PATH, CollectorResult(CollectorId.C1_PATH, CollectorResult.Status.OK))
        val report = engine(ThrowingCollector(CollectorId.C2_MOUNT), ok).scan(input, ScanTier.L2)
        assertEquals(2, report.collectorResults.size)
        assertTrue(CollectorId.C2_MOUNT in report.degradedCollectors)
        assertEquals(CollectorResult.Status.BLOCKED, report.collectorResults.first { it.collector == CollectorId.C2_MOUNT }.status)
    }

    // Replay representative observations.

    @Test
    fun managerDoesNotChangeIndependentRuleOrVerdict() {
        for ((framework, signal, grade, expected) in listOf(
            Case("ksu", "behavior.ksu_supercall", Confidence.B, 10),
            Case("magisk", "path.debug_ramdisk.magisk", Confidence.C, 8),
        )) {
            val direct = finding(signal, grade, framework).let {
                if (signal.startsWith("path.")) it.copy(collector = CollectorId.C1_PATH, category = Finding.Category.ROOT_USERSPACE) else it
            }
            val app = finding("app.$framework", Confidence.B, framework).copy(collector = CollectorId.C5_APP_FINGERPRINT)
            val baseline = replay(direct).verdict
            val mixed = replay(direct, app).verdict
            assertEquals(expected, mixed.riskScore)
            assertFalse2(mixed.conclusive)
            assertEquals(baseline.copy(evidenceVector = listOf(signal, app.ruleId)), mixed)
        }
    }

    private data class Case(val framework: String, val signal: String, val grade: Confidence, val expected: Int)

    private fun replay(vararg observations: Finding): DetectionEngine.ScanReport {
        val probes = observations.groupBy { it.collector }.map { (id, rows) ->
            FixedCollector(id, CollectorResult(id, CollectorResult.Status.OK, rows))
        }
        val subject = engine(*probes.toTypedArray())
        return try { subject.scan(input) } finally { subject.shutdown() }
    }

    @Test fun installationEvidenceCannotScoreOrConfirmAnotherDomain() {
        val apps = listOf(
            finding("app.magisk", Confidence.B, "magisk").copy(collector = CollectorId.C5_APP_FINGERPRINT),
            finding("app.ksu", Confidence.B, "ksu").copy(collector = CollectorId.C5_APP_FINGERPRINT),
            finding("path.hma.test", Confidence.C, "hma", Finding.Category.ANTI_DETECT_PRESENT)
                .copy(collector = CollectorId.C1_PATH, raw = mapOf("path" to "/data/data/org.example.tool")),
            finding("screenshare.remote_desktop.demo", Confidence.B, "demo", Finding.Category.REMOTE_CONTROL)
                .copy(collector = CollectorId.C12_SCREEN_SHARE),
        )
        val result = replay(*apps.toTypedArray())
        assertEquals(apps, result.findings)
        assertEquals(apps.map { it.ruleId }, result.verdict.evidenceVector)
        assertEquals(0, result.verdict.riskScore)
        assertFalse2(result.verdict.conclusive || result.verdict.antiDetectPresent)
        assertTrue(result.verdict.frameworkScores.isEmpty() && result.verdict.categories.isEmpty())
    }

    @Test
    fun replayStrongHookSignalAloneIsConclusive() {
        val report = engine(
            FixedCollector(
                CollectorId.C7_CODE_INTEGRITY,
                CollectorResult(
                    CollectorId.C7_CODE_INTEGRITY,
                    CollectorResult.Status.OK,
                    listOf(finding("integrity.prologue.x", Confidence.A, null, Finding.Category.HOOK)),
                ),
            ),
        ).scan(input)
        assertTrue(report.verdict.conclusive)
        assertTrue(Finding.Category.HOOK in report.verdict.categories)
    }

    @Test
    fun replayAntiDetectEnvironmentFlagged() {
        val report = engine(
            FixedCollector(
                CollectorId.C2_MOUNT,
                CollectorResult(
                    CollectorId.C2_MOUNT,
                    CollectorResult.Status.OK,
                    listOf(finding("mount.too_clean", Confidence.B, null, Finding.Category.ANTI_DETECT_PRESENT)),
                ),
            ),
        ).scan(input)
        assertTrue(report.verdict.antiDetectPresent)
    }

    @Test
    fun cleanScanVerdictIsQuiet() {
        val report = engine(FixedCollector(CollectorId.C1_PATH, CollectorResult(CollectorId.C1_PATH, CollectorResult.Status.OK))).scan(input)
        assertEquals(0, report.verdict.riskScore)
        assertTrue(report.verdict.evidenceVector.isEmpty())
        assertFalse2(report.verdict.conclusive)
    }

    private fun assertFalse2(b: Boolean) = kotlin.test.assertFalse(b)
}
