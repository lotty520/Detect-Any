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
 * Run the selected collectors in parallel against a shared deadline.
 */
class DetectionEngine(
    private val collectors: List<Collector>,
    private val rules: RulesEngine,
    private val scoreModel: ScoreModel = ScoreModel(),
    /** Add key attestation for L3 when configured. */
    private val attestationCollector: Collector? = null,
    /** Quick scan subset. */
    private val fastCollectorIds: Set<CollectorId> = setOf(CollectorId.C1_PATH, CollectorId.C3_PROPERTY),
    /**
     * Create daemon workers that can be replaced after a timeout.
     */
    private val executorFactory: () -> ExecutorService = { defaultExecutor() },
    /**
     * Use one deadline rather than multiplying the budget by the number of collectors.
     */
    private val collectorTimeoutMs: Long = DEFAULT_COLLECTOR_TIMEOUT_MS,
    private val expectedCollectors: ((ScanTier) -> Set<CollectorId>)? = null,
) {

    private val lock = Any()

    /** Access the active executor under the lock. */
    private var executor: ExecutorService = executorFactory()

    /** Keep the executor alive while scans are in flight. */
    private var activeScans = 0

    /** Defer recycling until other scans finish. */
    private var recyclePending = false

    data class ScanReport(
        val tier: ScanTier,
        val verdict: ScanVerdict,
        val collectorResults: List<CollectorResult>,
        val degradedCollectors: List<CollectorId>,
        val elapsedMs: Long,
        val coverage: ScanCoverage,
        /**
         * Include self-protection evidence in reports even when collectors return no findings.
         */
        val extraFindings: List<Finding> = emptyList(),
        /** Null when the caller did not supply a separate self-check. */
        val traceReadable: Boolean? = null,
    ) {
        val l1Boolean: Boolean get() = verdict.conclusive
        /** Stable order for report-local evidence indices, including duplicate observations. */
        val findings: List<Finding> get() = collectorResults.flatMap { it.findings } + extraFindings
    }

    /** Optional single-scan counters. Never attach diagnostic data to a report. */
    class Timings {
        @Volatile var maxQueueNs = 0L
            private set
        @Volatile var maxExecutionNs = 0L
            private set
        @Volatile var completed = 0
            private set

        @Synchronized internal fun record(queue: Long, execution: Long) {
            maxQueueNs = maxOf(maxQueueNs, queue)
            maxExecutionNs = maxOf(maxExecutionNs, execution)
            completed++
        }
    }

    fun scan(input: ScanInput, tier: ScanTier = ScanTier.L2, extraFindings: List<Finding> = emptyList()): ScanReport =
        scan(input, tier, extraFindings, null)

    fun scan(input: ScanInput, tier: ScanTier, extraFindings: List<Finding>, timings: Timings?): ScanReport {
        val pool = synchronized(lock) {
            activeScans++
            executor
        }
        try {
            return scanWith(pool, input, tier, extraFindings, timings)
        } finally {
            synchronized(lock) {
                activeScans--
                // Only the final active scan may replace the shared executor.
                if (activeScans == 0 && recyclePending) {
                    recycleLocked()
                    recyclePending = false
                }
            }
        }
    }

    private fun scanWith(pool: ExecutorService, input: ScanInput, tier: ScanTier, extraFindings: List<Finding>,
                         timings: Timings?): ScanReport {
        val start = System.nanoTime()
        val deadline = if (collectorTimeoutMs <= 0) Long.MAX_VALUE else start + TimeUnit.MILLISECONDS.toNanos(collectorTimeoutMs)
        val selected = when (tier) {
            ScanTier.L1 -> collectors.filter { it.id in fastCollectorIds }
            ScanTier.L2 -> collectors
            ScanTier.L3 -> collectors + listOfNotNull(attestationCollector)
        }

        // Expose individual failures as coverage gaps while collecting other results.
        val scheduled = selected.map { it.id }
        val expected = expectedCollectors?.invoke(tier) ?: scheduled.toSet()
        val futures = selected.map { c ->
            try {
                val submitted = if (timings != null) System.nanoTime() else 0L
                CompletableFuture.supplyAsync({
                    val t0 = System.nanoTime()
                    val r = runCatching { c.collect(input) }.getOrElse {
                        blocked(c, it.message ?: it.javaClass.simpleName)
                    }
                    val duration = System.nanoTime() - t0
                    timings?.record(t0 - submitted, duration)
                    val ms = duration / 1_000_000
                    r.copy(meta = r.meta + ("elapsedMs" to ms.toString()))
                }, pool)
            } catch (e: RejectedExecutionException) {
                // A closed executor makes this collector unavailable.
                CompletableFuture.completedFuture(blocked(c, "executor rejected: ${e.message ?: "shut down"}"))
            }
        }

        // Wait only until the shared deadline and mark unfinished work as blocked.
        val timeouts = mutableSetOf<CollectorId>()
        val collected = selected.mapIndexed { index, c ->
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
        if (timeouts.isNotEmpty()) synchronized(lock) { recyclePending = true } // Defer replacement to scan cleanup.

        val results = withSystemCaContext(collected)
        val findings = results.flatMap { it.findings } + extraFindings
        // FR-001. Exclude installation signals before bonuses and independent-domain checks.
        // Keep historical evidence readable, but never score retired or corroborating rows.
        val core = findings.filterNot {
            it.isAppListEvidence || it.ruleId == "behavior.ptrace_residue" ||
                it.ruleId == "selfguard.debugger_attached" || it.sharesMappingWith(findings)
        }
        val verdict = scoreModel.score(core, rules.evaluate(core)).copy(
            evidenceVector = findings.map { it.ruleId }.distinct(),
        )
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

    private fun Finding.sharesMappingWith(rows: List<Finding>): Boolean {
        if (collector != CollectorId.C9_INSTRUMENTATION) return false
        val primary = raw["sameMappingAs"] ?: return false
        return primary.startsWith("frida.maps.") && primary != ruleId &&
            rows.any { it.collector == collector && it.ruleId == primary && "sameMappingAs" !in it.raw }
    }

    /** FR-104: describe co-occurrence within this scan without introducing another scoring input. */
    private fun withSystemCaContext(results: List<CollectorResult>): List<CollectorResult> {
        val network = results.singleOrNull { it.collector == CollectorId.C11_BEHAVIORAL }
            ?.takeUnless { it.status == CollectorResult.Status.BLOCKED } ?: return results
        val ids = network.findings.filter {
            it.collector == network.collector && it.category == Finding.Category.NETWORK_MITM
        }.map { it.ruleId }
        val context = buildList {
            if ("network.proxy_set" in ids || "network.global_proxy_set" in ids) add("proxy configured")
            if ("network.vpn_active" in ids) add("VPN active")
        }
        if (context.isEmpty()) return results
        val summary = context.joinToString(", ")
        return results.map { row ->
            if (row.collector != CollectorId.C2_MOUNT || row.status == CollectorResult.Status.BLOCKED) row
            else row.copy(findings = row.findings.map { hit ->
                if (hit.collector == row.collector && hit.category == Finding.Category.NETWORK_MITM &&
                    !hit.framework.isNullOrBlank() && hit.ruleId == "system_ca.${hit.framework}") {
                    hit.copy(
                        detail = "${hit.detail} Also observed in this scan ($summary).",
                        raw = hit.raw + ("networkContext" to summary),
                    )
                } else hit
            })
        }
    }

    private fun blocked(c: Collector, error: String): CollectorResult =
        CollectorResult(c.id, CollectorResult.Status.BLOCKED, meta = mapOf("error" to error))

    /**
     * Replace the pool under the lock because cancelled work may continue occupying threads.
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
