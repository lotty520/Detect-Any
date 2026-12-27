package com.detectany.app

import com.detectany.sdk.internal.Sample

import com.detectany.collectors.props.PropertyCollector
import com.detectany.core.model.*
import com.detectany.protocol.v1.*

/** Capture the actual trace, including nulls. Never reconstruct it from findings. */
internal class PropertyCapture(
    private val entries: List<SignatureEntries.PropertyEntry>,
    private val read: (String) -> Sample,
) : Collector {
    override val id = CollectorId.C3_PROPERTY
    private val keys = PropertyCollector.quickKeys(entries).toList()
    private val reads = mutableListOf<Pair<String, Sample>>()
    val count get() = reads.size
    private var used = false

    override fun collect(input: ScanInput): CollectorResult {
        if (used || keys.size != 17 || input.tier != ScanTier.L1) return CollectorResult(id, CollectorResult.Status.BLOCKED)
        used = true
        val delegate = PropertyCollector(signatureEntries = entries, directReader = { key ->
            val sample = try {
                read(key)
            } catch (_: Exception) {
                Sample(null, Reading.READ_FAILED, Completeness.INAPPLICABLE)
            } catch (_: LinkageError) {
                Sample(null, Reading.READ_FAILED, Completeness.INAPPLICABLE)
            }
            reads.add(key to sample)
            sample.value
        })
        return delegate.collect(input)
    }

    fun <T> consume(project: (List<Sample>, Map<Int, Sample>, Sample) -> T): T {
        try {
            check(reads.take(keys.size).map { it.first } == keys)
            val first = reads.take(keys.size).map { it.second }
            val missing = (6..17).filter { first[it-1].value == null }
            check(reads.drop(keys.size).map { it.first } == missing.map { keys[it-1] } + keys.first())
            val supplemental = missing.zip(reads.drop(keys.size).map { it.second }).toMap()
            return project(first, supplemental, reads.last().second)
        } finally {
            reads.clear()
        }
    }
}
