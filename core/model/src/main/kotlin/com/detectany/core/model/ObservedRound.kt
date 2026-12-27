package com.detectany.core.model

import java.util.concurrent.atomic.AtomicBoolean

/** Optional one-shot L2 comparison. Publish only the completed snapshot of this worker. */
class ObservedRound<T : Any>(
    private val source: Collector,
    private val run: (ScanInput) -> Pair<CollectorResult, T?>,
) : Collector {
    override val id = source.id
    private val started = AtomicBoolean()
    @Volatile var observation: T? = null
        private set

    override fun collect(input: ScanInput): CollectorResult {
        if (!started.compareAndSet(false, true)) return CollectorResult(id, CollectorResult.Status.BLOCKED)
        if (input.tier != ScanTier.L2) return source.collect(input)
        val (result, sample) = run(input)
        observation = sample
        return result
    }
}
