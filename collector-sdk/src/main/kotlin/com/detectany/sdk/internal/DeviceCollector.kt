package com.detectany.sdk.internal

import com.detectany.collector.BoundedRunner
import com.detectany.sdk.internal.QuickProjection.Companion.PATH
import com.detectany.sdk.internal.QuickProjection.Companion.TARGET
import com.detectany.sdk.internal.QuickProjection.Companion.PAIR
import com.detectany.sdk.internal.QuickProjection.Companion.BOOT
import com.detectany.protocol.*
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString
import java.util.concurrent.atomic.AtomicBoolean

/** Construct once from the host's approved, local v26 snapshot. Never accept targets from a frame.
 * No transport, scoring or reporting dependencies. Use from a worker thread. */
internal class DeviceCollector(
    private val trusted: SessionGrant, paths: List<String>, keys: List<String>,
    private val condition: String, private val runner: BoundedRunner,
    private val onAuthorized: () -> Unit = {},
) {
    private val files = paths.toList()
    private val properties = keys.toList()
    private val items = trusted.itemsList.associateBy { it.capabilityId }
    private val used = AtomicBoolean()

    init {
        require(files.distinct().size == 4 && files.size == 4 && properties.size == 17 &&
            properties.distinct().size == 17 && condition.isNotEmpty())
        require(trusted.plan == AndroidQuickV1.VERSION && items.keys == setOf(PATH, TARGET, PAIR, BOOT))
        require(items.size == trusted.itemsCount && items.values.map { it.itemId }.distinct().size == items.size)
        require(items.values.all { it == AndroidQuickV1.item(it.itemId, it.capabilityId, true) })
    }

    fun collect(request: ByteString, response: ByteArray, nowMs: Long): ByteArray =
        run(request, response, nowMs) { envelope(it).toByteArray() }

    /** Submit these exact bytes through EvaluationClient. Retries must never recollect. */
    fun collectRequest(request: ByteString, response: ByteArray, nowMs: Long): ByteArray =
        run(request, response, nowMs) { encodeRequest(request, it) }

    private fun run(request: ByteString, response: ByteArray, nowMs: Long,
                    encode: DeviceProjection.(List<ObservationBlock>) -> ByteArray): ByteArray {
        val started = System.nanoTime()
        val authorized = Wire.grant(response,false,Limits.PILOT,request,trusted)
        require(authorized.hasGrant() && nowMs in trusted.issuedAtMs until trusted.expiresAtMs)
        require(used.compareAndSet(false,true))
        onAuthorized()
        val budget = minOf(trusted.deadlineMs.toLong(), trusted.expiresAtMs - nowMs) * 1_000_000L
        val blocks = QuickRead(trusted.scanId, trusted.plan, trusted.itemsList,
            files, properties, condition, runner).read(started, budget)
        val bytes = DeviceProjection(trusted).encode(blocks)
        if (System.nanoTime() - started >= budget) throw CollectionFailure(BoundedRunner.State.TIMEOUT)
        return bytes
    }
}
