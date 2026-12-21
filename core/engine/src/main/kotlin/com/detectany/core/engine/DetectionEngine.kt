package com.detectany.core.engine

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.RulesEngine
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

private fun defaultExecutor(): ExecutorService = Executors.newFixedThreadPool(
    Runtime.getRuntime().availableProcessors().coerceIn(2, 4),
) { r ->
    Thread(r, "DetectAny-Collector").apply { isDaemon = true }
}

/**
 * 检测引擎（任务 4.4 + 时延优化 2026-11-06）：
 * - 并行采集器执行（L2: 总耗时 ≈ max(单采集器) 而非 sum）
 * - L1 快通道（≤10ms）：仅 C1 路径 + C3 属性，共享 daemon 线程池
 * - 逐采集器耗时注入 meta
 * - 单采集器预算（2026-12-14 审计修复，见 [collectorTimeoutMs]）
 */
class DetectionEngine(
    private val collectors: List<Collector>,
    private val rules: RulesEngine,
    private val scoreModel: ScoreModel = ScoreModel(),
    /** P2-1：L3 档专属采集器（硬件证明）；null = L3 退化为 L2 同集 */
    private val attestationCollector: Collector? = null,
    /** L1 快集合 */
    private val fastCollectorIds: Set<CollectorId> = setOf(CollectorId.C1_PATH, CollectorId.C3_PROPERTY),
    /**
     * 并行线程池工厂（daemon：不阻塞 JVM 退出；IO 型采集器为主，核数即够）。
     * 以工厂而非实例注入：超时后需要整池重建（见 [recycleLocked]）。
     */
    private val executorFactory: () -> ExecutorService = { defaultExecutor() },
    /**
     * 单采集器预算（2026-12-14 审计修复）。原实现 join() 无界等待：任一采集器卡死，
     * 整次扫描（连同 UI 的 scanning 状态）永不返回——华为测试进程曾被系统限流卡到 ~580s。
     * 预算以扫描起点为统一截止；逾期采集器 → BLOCKED(timeout)（降级透明、不计分，其余采集器
     * 结果照常保留），整次扫描时长 ≤ 预算。默认 10s ≈ 实测最慢合法 L2（~3.4s）的 3 倍，
     * 且高于 C13 自身的 5s 预算。≤0 = 不设预算（仅测试/工具用）。
     */
    private val collectorTimeoutMs: Long = DEFAULT_COLLECTOR_TIMEOUT_MS,
    private val expectedCollectors: ((ScanTier) -> Set<CollectorId>)? = null,
) {

    private val lock = Any()

    /** 当前线程池；仅在 [lock] 内读写。 */
    private var executor: ExecutorService = executorFactory()

    /** 在途扫描数：>0 时不得换池（见 [recycleLocked]）。 */
    private var activeScans = 0

    /** 有扫描超时、但因另一次扫描在途而推迟的换池。 */
    private var recyclePending = false

    data class ScanReport(
        val tier: ScanTier,
        val verdict: ScanVerdict,
        val collectorResults: List<CollectorResult>,
        val degradedCollectors: List<CollectorId>,
        val elapsedMs: Long,
        val coverage: ScanCoverage,
        /**
         * 管道外并入评分的发现（selfguard 巡检）。报告模型 MUST 连同 collectorResults 一起
         * 呈现与导出——2026-12-14 审计修复：此前只进评分不进报告，A 级命中时页面却显示
         * 「✓ Clean: no findings」。
         */
        val extraFindings: List<Finding> = emptyList(),
    ) {
        val l1Boolean: Boolean get() = verdict.conclusive
    }

    fun scan(input: ScanInput, tier: ScanTier = ScanTier.L2, extraFindings: List<Finding> = emptyList()): ScanReport {
        val pool = synchronized(lock) {
            activeScans++
            executor
        }
        try {
            return scanWith(pool, input, tier, extraFindings)
        } finally {
            synchronized(lock) {
                activeScans--
                // 换池推迟到最后一个在途扫描收尾：shutdownNow 会打断同池上另一次在途扫描
                if (activeScans == 0 && recyclePending) {
                    recycleLocked()
                    recyclePending = false
                }
            }
        }
    }

    private fun scanWith(pool: ExecutorService, input: ScanInput, tier: ScanTier, extraFindings: List<Finding>): ScanReport {
        val start = System.nanoTime()
        val deadline = if (collectorTimeoutMs <= 0) Long.MAX_VALUE else start + TimeUnit.MILLISECONDS.toNanos(collectorTimeoutMs)
        val selected = when (tier) {
            ScanTier.L1 -> collectors.filter { it.id in fastCollectorIds }
            ScanTier.L2 -> collectors
            ScanTier.L3 -> collectors + listOfNotNull(attestationCollector)
        }

        // 并行执行全部选中采集器（单项失败不中断整体，specs：降级透明）
        val scheduled = selected.map { it.id }
        val expected = expectedCollectors?.invoke(tier) ?: scheduled.toSet()
        val futures = selected.map { c ->
            try {
                CompletableFuture.supplyAsync({
                    val t0 = System.nanoTime()
                    val r = runCatching { c.collect(input) }.getOrElse {
                        blocked(c, it.message ?: it.javaClass.simpleName)
                    }
                    val ms = (System.nanoTime() - t0) / 1_000_000
                    r.copy(meta = r.meta + ("elapsedMs" to ms.toString()))
                }, pool)
            } catch (e: RejectedExecutionException) {
                // 线程池已被回收/关闭：该采集器降级，不让一次扫描整体失败
                CompletableFuture.completedFuture(blocked(c, "executor rejected: ${e.message ?: "shut down"}"))
            }
        }

        // 逐个等到统一截止；逾期 → BLOCKED(timeout)
        val timeouts = mutableSetOf<CollectorId>()
        val results = selected.mapIndexed { index, c ->
            val future = futures[index]
            try {
                future.get(maxOf(0L, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)
            } catch (_: TimeoutException) {
                timeouts += scheduled[index]
                future.cancel(true)
                blocked(c, "collector timeout after ${collectorTimeoutMs}ms")
            } catch (e: ExecutionException) {
                blocked(c, e.cause?.message ?: e.javaClass.simpleName)
            } catch (_: CancellationException) {
                blocked(c, "collector cancelled")
            }
        }
        if (timeouts.isNotEmpty()) synchronized(lock) { recyclePending = true } // 真正换池在本函数返回后的 scan 收尾处

        val findings = results.flatMap { it.findings } + extraFindings
        val hits = rules.evaluate(findings)
        val verdict = scoreModel.score(findings, hits)
        val coverage = ScanCoverage.summarize(expected, scheduled, results, timeouts)
        val elapsed = (System.nanoTime() - start) / 1_000_000
        return ScanReport(
            tier = tier,
            verdict = verdict,
            coverage = coverage,
            collectorResults = results,
            degradedCollectors = results.filter { it.status != CollectorResult.Status.OK }.map { it.collector },
            elapsedMs = elapsed,
            extraFindings = extraFindings,
        )
    }

    private fun blocked(c: Collector, error: String): CollectorResult =
        CollectorResult(c.id, CollectorResult.Status.BLOCKED, meta = mapOf("error" to error))

    /**
     * 超时后整池重建：被 cancel(true) 的卡死任务可能不响应中断、继续占着固定池的线程——
     * 下次扫描会被饿死（AttestationCollector 2026-11-11 华为真机实证的同款故障）。
     * 重建会 shutdownNow 旧池，所以只在没有在途扫描时做——否则会打断同一引擎上另一次在途
     * 扫描的任务（2026-12-15 审计返修）。MUST 在 [lock] 内调用。
     */
    private fun recycleLocked() {
        val stuck = executor
        executor = executorFactory()
        stuck.shutdownNow()
    }

    fun shutdown() {
        synchronized(lock) { executor.shutdown() }
    }

    companion object {
        const val DEFAULT_COLLECTOR_TIMEOUT_MS = 10_000L
    }
}
