package com.detectany.app

import com.detectany.sdk.internal.PathObserver

import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.protocol.v1.*

/** Test-only, single-use observer on the same backend calls that feed the legacy collector. */
internal class PathCapture(
    entries: List<SignatureEntries.PathEntry>,
    backend: SyscallBackend,
    view: TriplePathExecutor.JavaStatView,
) : Collector {
    private val targets = entries.filter { it.confidence != Confidence.C }
    private val observer = PathObserver(targets.map { it.path }, backend, view)
    private val delegate = PathProbeCollector(entries, observer.executor)
    override val id = delegate.id
    val rows get() = observer.rows
    override fun collect(input: ScanInput): CollectorResult {
        if (rows.isNotEmpty() || input.tier != ScanTier.L1 || targets.size != 4) {
            return CollectorResult(id, CollectorResult.Status.BLOCKED, emptyList())
        }
        val result = delegate.collect(input)
        observer.finish()
        return result
    }

}
