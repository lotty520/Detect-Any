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

/** 2026-12-14 审计修复：单采集器预算（join 无界等待 → 卡死即整次扫描挂起）+ 管道外发现进报告。 */
class DetectionEngineTimeoutTest {

    /** 卡死采集器：忽略中断，直到 [release] 置位（测试收尾释放，不留悬挂线程）。 */
    private class HungCollector(override val id: CollectorId, private val release: AtomicBoolean) : Collector {
        override fun collect(input: ScanInput): CollectorResult = hang(id, release)
    }

    /** 首次调用卡死、之后正常——用于验证「超时后换池，后续扫描不被饿死」。 */
    private class HangOnceCollector(override val id: CollectorId, private val release: AtomicBoolean) : Collector {
        private val calls = AtomicInteger()
        override fun collect(input: ScanInput): CollectorResult =
            if (calls.incrementAndGet() == 1) hang(id, release) else CollectorResult(id, CollectorResult.Status.OK)
    }

    private class OkCollector(override val id: CollectorId) : Collector {
        override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK)
    }

    /** 可中断的慢采集器：睡 [millis] 后正常返回；被换池 shutdownNow 打断时以 BLOCKED 返回。 */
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
                    // 模拟不响应中断的阻塞 IO
                }
            }
            return CollectorResult(id, CollectorResult.Status.OK)
        }
    }

    private val rules = RulesEngine(BundledRuleSet.ruleSet)
    private val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    /** 单线程池：最易被卡死任务饿死的形态。 */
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
            // 其余采集器结果照常保留；逾期者不计分
            assertEquals(CollectorResult.Status.OK, report.collectorResults.first { it.collector == CollectorId.C1_PATH }.status)
            assertEquals(listOf(CollectorId.C2_MOUNT), report.degradedCollectors)
            assertEquals(0, report.verdict.riskScore)
            assertFalse(report.verdict.conclusive)
            assertTrue(report.elapsedMs < 5_000, "扫描应在预算量级内返回，实测 ${report.elapsedMs}ms")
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
            // 单线程池下三个卡死任务串行排队：若按「各采集器各自计时」则需 3×500ms，后两个甚至尚未开跑
            assertTrue(report.elapsedMs < 2_500, "统一截止应把整次扫描压在预算量级，实测 ${report.elapsedMs}ms")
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
            // 第一次扫描把唯一的线程让给卡死任务 → 超时降级
            val first = engine.scan(input)
            assertEquals(CollectorResult.Status.BLOCKED, first.collectorResults.single().status)

            // 卡死线程仍占着旧池；第二次扫描必须跑在新池上并正常完成
            val second = engine.scan(input)
            assertEquals(CollectorResult.Status.OK, second.collectorResults.single().status, "超时后必须换池，否则后续扫描排队饿死（永久超时）")
            assertTrue(second.elapsedMs < 2_000, "第二次扫描不应再等预算，实测 ${second.elapsedMs}ms")
        } finally {
            release.set(true)
            engine.shutdown()
        }
    }

    @Test
    fun timeoutWhileAnotherScanIsInFlightDefersTheRecycle() {
        // 2026-12-15 审计返修：换池 = shutdownNow 旧池。L2 超时换池时若 L1 仍在同一池上跑，
        // 它的采集器线程会被打断——在途扫描凭空多出 BLOCKED。换池必须推迟到在途扫描收尾。
        val release = AtomicBoolean(false)
        val engine = DetectionEngine(
            // C1 属于 L1 快集合；只有 L2 才会带上卡死的 C2
            collectors = listOf(SlowCollector(CollectorId.C1_PATH, 300L), HungCollector(CollectorId.C2_MOUNT, release)),
            rules = rules,
            collectorTimeoutMs = 400L,
        )
        val callers = Executors.newFixedThreadPool(2) { r ->
            Thread(r, "test-scan").apply { isDaemon = true }
        }
        try {
            // t≈0：L2 的 C2 卡死 → t≈400 超时，触发换池
            val l2 = callers.submit<DetectionEngine.ScanReport> { engine.scan(input, ScanTier.L2) }
            Thread.sleep(150)
            // t≈150：L1 只有 C1，t≈450 正常结束（预算内）——正好跨过 L2 的换池时刻
            val l1 = callers.submit<DetectionEngine.ScanReport> { engine.scan(input, ScanTier.L1) }

            assertEquals(ScanCoverage.State.INCOMPLETE, l2.get().coverage.state)
            assertEquals(ScanCoverage.State.COMPLETE, l1.get().coverage.state)
            val hung = l2.get().collectorResults.first { it.collector == CollectorId.C2_MOUNT }
            assertEquals(CollectorResult.Status.BLOCKED, hung.status)
            assertTrue(hung.meta["error"].orEmpty().contains("timeout"), hung.meta.toString())
            val slow = l1.get().collectorResults.single()
            assertEquals(CollectorResult.Status.OK, slow.status, "在途扫描不得因另一次扫描换池被中断：${slow.meta}")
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
        assertEquals(listOf(extra), report.extraFindings, "管道外发现必须随报告透出（供 presenter/exporter 直译）")
        assertTrue(report.collectorResults.flatMap { it.findings }.isEmpty(), "管道外发现不混入采集器结果")
        assertTrue(report.verdict.conclusive, "管道外发现照常参与评分")
        assertTrue("selfguard.repackaged_signature" in report.verdict.evidenceVector)
    }
}
