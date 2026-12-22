package com.detectany.feature.attestation

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * C13 performs bounded hardware key attestation for L3. Play Integrity is a separate service.
 */
class AttestationCollector internal constructor(
    /** Inject the service operation for tests. */
    private val run: () -> AttestationService.Outcome?,
    private val timeoutMs: Long,
) : Collector {

    constructor(service: AttestationService, timeoutMs: Long = 5000L) : this({ service.run() }, timeoutMs)

    override val id: CollectorId = CollectorId.C13_ATTESTATION

    // Replace a worker after timeout so one unresponsive operation cannot block future scans.
    @Volatile
    private var executor: java.util.concurrent.ExecutorService = newExecutor()

    private fun newExecutor(): java.util.concurrent.ExecutorService =
        Executors.newSingleThreadExecutor { r ->
            Thread(r, "DetectAny-Attest").apply { isDaemon = true }
        }

    override fun collect(input: ScanInput): CollectorResult = try {
        // Select the value-returning Callable overload explicitly.
        val future: java.util.concurrent.Future<AttestationService.Outcome?> = executor.submit(
            java.util.concurrent.Callable { runCatching { run() }.getOrNull() }
        )
        val outcome = try {
            future.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            android.util.Log.w("C13", "attestation timeout after ${timeoutMs}ms; recycling executor")
            future.cancel(true)
            // Cancellation alone cannot free a worker blocked in platform code.
            runCatching { executor.shutdownNow() }
            executor = newExecutor()
            null
        }

        when (outcome) {
            null -> CollectorResult(
                collector = id,
                status = CollectorResult.Status.DEGRADED,
                findings = listOf(timeoutInfo()),
                meta = mapOf("attest" to "timeout", "budgetMs" to timeoutMs.toString()),
            )
            is AttestationService.Outcome.Trusted -> {
                CollectorResult(
                    collector = id,
                    status = coverageStatus(outcome.revocation),
                    findings = outcome.findings,
                    meta = mapOf(
                        "attest" to "trusted",
                        "verdict" to "hardware-backed chain verified",
                        "patchLevel" to (outcome.description.rootOfTrust?.verifiedBootState?.toString() ?: "?"),
                    ) + coverageMeta(outcome.revocation),
                )
            }
            is AttestationService.Outcome.Degraded -> CollectorResult(
                collector = id,
                status = CollectorResult.Status.DEGRADED,
                findings = outcome.findings,
                meta = mapOf("attest" to "degraded", "reason" to outcome.reason.take(120)) +
                    outcome.revocation?.let(::coverageMeta).orEmpty(),
            )
            is AttestationService.Outcome.SpoofSuspected -> CollectorResult(
                collector = id,
                status = if (outcome.chainRejected) CollectorResult.Status.DEGRADED else coverageStatus(outcome.revocation),
                findings = outcome.findings,
                meta = mapOf("attest" to "spoof_suspected", "reason" to outcome.reason.take(120)) +
                    coverageMeta(outcome.revocation) +
                    (if (outcome.chainRejected) mapOf("chain" to "rejected") else emptyMap()),
            )
            else -> CollectorResult(collector = id, status = CollectorResult.Status.DEGRADED, meta = mapOf("attest" to "unreachable"))
        }
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    private fun coverageStatus(revocation: CrlStore.Revocation) =
        if (revocation.source == CrlStore.Source.UNAVAILABLE) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK

    private fun coverageMeta(revocation: CrlStore.Revocation) =
        mapOf("crl" to revocation.source.name.lowercase()) +
            (revocation.reason?.let { mapOf("crlNote" to it.take(120)) } ?: emptyMap())

    private fun timeoutInfo() = Finding(
        ruleId = "attest.degraded.timeout",
        collector = id,
        confidence = Confidence.C,
        category = Finding.Category.ATTESTATION_SPOOF,
        framework = null,
        detail = "Hardware attestation exceeded ${timeoutMs}ms budget (Keymaster cold start / throttling) — collect, do not trust",
        raw = mapOf("budgetMs" to timeoutMs.toString()),
    )
}
