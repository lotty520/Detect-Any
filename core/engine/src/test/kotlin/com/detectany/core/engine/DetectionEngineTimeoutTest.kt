package com.detectany.core.engine

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Test deadlines, worker replacement and additional findings. */
class DetectionEngineTimeoutTest {

    /** Ignore interrupts until explicitly released. Clean up the thread after each test. */
    private class HungCollector(override val id: CollectorId, private val release: AtomicBoolean) : Collector {
        override fun collect(input: ScanInput): CollectorResult = hang(id, release)
    }

    /** Block only the first call to exercise pool recovery. */
    private class HangOnceCollector(override val id: CollectorId, private val release: AtomicBoolean) : Collector {
        private val calls = AtomicInteger()
        override fun collect(input: ScanInput): CollectorResult =
            if (calls.incrementAndGet() == 1) hang(id, release) else CollectorResult(id, CollectorResult.Status.OK)
    }

    private class OkCollector(override val id: CollectorId) : Collector {
        override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK)
    }

    /** An interruptible collector returns a blocked result on cancellation. */
    private class SlowCollector(override val id: CollectorId, private val millis: Long) : Collector {
        override fun collect(input: ScanInput): CollectorResult = try {
            Thread.sleep(millis)
            CollectorResult(id, CollectorResult.Status.OK)
        } catch (_: InterruptedException) {
            CollectorResult(id, CollectorResult.Status.BLOCKED, meta = mapOf("error" to "interrupted"))
        }
    }

    private companion object {
        fun hang(id: CollectorId, release: AtomicBoolean): CollectorResult {
            while (!release.get()) {
                try {
                    Thread.sleep(50)
                } catch (_: InterruptedException) {
                    // Simulate uninterruptible I/O.
                }
            }
            return CollectorResult(id, CollectorResult.Status.OK)
        }
    }

    private val rules = RulesEngine(BundledRuleSet.ruleSet)
    private val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    /** A single worker exposes starvation immediately. */
    private fun singleThreadFactory(): () -> ExecutorService = {
        Executors.newSingleThreadExecutor { r ->
            Thread(r, "test-collector").apply { isDaemon = true }
        }
    }

    @Test
    fun hungCollectorTimesOutAsBlockedAndScanCompletes() {
        val release = AtomicBoolean(false)
        try {
            val report = DetectionEngine(
                collectors = listOf(OkCollector(CollectorId.C1_PATH), HungCollector(CollectorId.C2_MOUNT, release)),
                rules = rules,
                collectorTimeoutMs = 500L,
            ).scan(input)

            val hung = report.collectorResults.first { it.collector == CollectorId.C2_MOUNT }
            assertEquals(CollectorResult.Status.BLOCKED, hung.status)
            assertTrue(hung.meta["error"].orEmpty().contains("timeout"), hung.meta.toString())
            // Keep completed results even when another collector times out.
            assertEquals(CollectorResult.Status.OK, report.collectorResults.first { it.collector == CollectorId.C1_PATH }.status)
            assertEquals(listOf(CollectorId.C2_MOUNT), report.degradedCollectors)
            assertEquals(0, report.verdict.riskScore)
            assertFalse(report.verdict.conclusive)
            assertTrue(report.elapsedMs < 5_000, "Expected the scan to finish near its budget, took ${report.elapsedMs}ms")
        } finally {
            release.set(true)
        }
    }

    @Test
    fun singleDeadlineBoundsTheWholeScanNotPerCollector() {
        val release = AtomicBoolean(false)
        try {
            val hung = listOf(
                HungCollector(CollectorId.C2_MOUNT, release),
                HungCollector(CollectorId.C5_APP_FINGERPRINT, release),
                HungCollector(CollectorId.C8_BEHAVIOR, release),
            )
            val report = DetectionEngine(
                collectors = hung,
                rules = rules,
                executorFactory = singleThreadFactory(),
                collectorTimeoutMs = 500L,
            ).scan(input)
            // Queued work shares the same deadline even if it never starts.
            assertTrue(report.elapsedMs < 2_500, "Expected one deadline for the entire scan, took ${report.elapsedMs}ms")
            assertTrue(
                report.collectorResults.all { it.status == CollectorResult.Status.BLOCKED && it.meta["error"].orEmpty().contains("timeout") },
                report.collectorResults.toString(),
            )
            assertEquals(3, report.degradedCollectors.size)
        } finally {
            release.set(true)
        }
    }

    @Test
    fun executorIsRecycledAfterTimeoutSoLaterScansAreNotStarved() {
        val release = AtomicBoolean(false)
        val engine = DetectionEngine(
            collectors = listOf(HangOnceCollector(CollectorId.C1_PATH, release)),
            rules = rules,
            executorFactory = singleThreadFactory(),
            collectorTimeoutMs = 500L,
        )
        try {
            // The first scan consumes the only worker.
            val first = engine.scan(input)
            assertEquals(CollectorResult.Status.BLOCKED, first.collectorResults.single().status)

            // The second scan needs fresh capacity while the first worker remains blocked.
            val second = engine.scan(input)
            assertEquals(CollectorResult.Status.OK, second.collectorResults.single().status, "Replace the timed-out pool to keep subsequent scans from starving")
            assertTrue(second.elapsedMs < 2_000, "The second scan should finish early, took ${second.elapsedMs}ms")
        } finally {
            release.set(true)
            engine.shutdown()
        }
    }

    @Test
    fun timeoutWhileAnotherScanIsInFlightDefersTheRecycle() {
        // Replacing a pool would interrupt other scans. Wait until all users finish.
        val release = AtomicBoolean(false)
        val engine = DetectionEngine(
            // C1 is in both tiers. Only L2 includes the blocked C2 in this test.
            collectors = listOf(SlowCollector(CollectorId.C1_PATH, 300L), HungCollector(CollectorId.C2_MOUNT, release)),
            rules = rules,
            collectorTimeoutMs = 400L,
        )
        val callers = Executors.newFixedThreadPool(2) { r ->
            Thread(r, "test-scan").apply { isDaemon = true }
        }
        try {
            // Start the full scan with a blocked mount collector.
            val l2 = callers.submit<DetectionEngine.ScanReport> { engine.scan(input, ScanTier.L2) }
            Thread.sleep(150)
            // Overlap the quick scan with the deadline of the full scan.
            val l1 = callers.submit<DetectionEngine.ScanReport> { engine.scan(input, ScanTier.L1) }

            assertEquals(ScanCoverage.State.INCOMPLETE, l2.get().coverage.state)
            assertEquals(ScanCoverage.State.COMPLETE, l1.get().coverage.state)
            val hung = l2.get().collectorResults.first { it.collector == CollectorId.C2_MOUNT }
            assertEquals(CollectorResult.Status.BLOCKED, hung.status)
            assertTrue(hung.meta["error"].orEmpty().contains("timeout"), hung.meta.toString())
            val slow = l1.get().collectorResults.single()
            assertEquals(CollectorResult.Status.OK, slow.status, "Replacing the pool interrupted an active scan: ${slow.meta}")
        } finally {
            release.set(true)
            callers.shutdownNow()
            engine.shutdown()
        }
    }

    @Test
    fun mixedFailureDoesNotChangeEvidenceOrLeakIntoNextScan() {
        val calls = AtomicInteger()
        val release = AtomicBoolean(false)
        val finished = java.util.concurrent.CountDownLatch(1)
        val hung = object : Collector {
            override val id = CollectorId.C9_INSTRUMENTATION
            override fun collect(input: ScanInput): CollectorResult {
                if (calls.incrementAndGet() == 1) {
                    hang(id, release)
                    finished.countDown()
                }
                return CollectorResult(id, CollectorResult.Status.OK)
            }
        }
        val failing = object : Collector {
            override val id = CollectorId.C6_MEMORY_MAP
            override fun collect(input: ScanInput): CollectorResult {
                if (!release.get()) error("collector timeout after 300ms")
                return CollectorResult(id, CollectorResult.Status.OK)
            }
        }
        val extra = Finding("selfguard.test", CollectorId.C7_CODE_INTEGRITY, Confidence.A,
            Finding.Category.REPACKAGED, null, "test", emptyMap())
        val engine = DetectionEngine(listOf(failing, hung), rules, collectorTimeoutMs = 300)
        try {
            val first = engine.scan(input, extraFindings = listOf(extra))
            release.set(true)
            assertTrue(finished.await(2, java.util.concurrent.TimeUnit.SECONDS))
            val second = engine.scan(input, extraFindings = listOf(extra))
            assertEquals(2, calls.get())
            assertEquals(ScanCoverage.State.INCOMPLETE, first.coverage.state)
            assertEquals(listOf(ScanCoverage.Reason.BLOCKED, ScanCoverage.Reason.TIMEOUT),
                first.coverage.collectors.map { it.reason })
            assertEquals(ScanCoverage.State.COMPLETE, second.coverage.state)
            assertEquals(first.verdict, second.verdict)
            assertTrue(first.verdict.conclusive)
        } finally {
            release.set(true)
            engine.shutdown()
        }
    }

    @Test
    fun extraFindingsAreScoredAndCarriedInReport() {
        val extra = Finding(
            ruleId = "selfguard.repackaged_signature",
            collector = CollectorId.C7_CODE_INTEGRITY,
            confidence = Confidence.A,
            category = Finding.Category.REPACKAGED,
            framework = null,
            detail = "replay",
            raw = emptyMap(),
        )
        val report = DetectionEngine(collectors = listOf(OkCollector(CollectorId.C1_PATH)), rules = rules)
            .scan(input, extraFindings = listOf(extra))
        assertEquals(listOf(extra), report.extraFindings, "The report should expose additional findings for display and export")
        assertTrue(report.collectorResults.flatMap { it.findings }.isEmpty(), "Additional findings must remain separate from collector results")
        assertTrue(report.verdict.conclusive, "Additional findings should contribute to scoring")
        assertTrue("selfguard.repackaged_signature" in report.verdict.evidenceVector)
    }
}
