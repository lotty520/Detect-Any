package com.detectany.sdk

import com.detectany.collector.BoundedRunner
import com.detectany.collector.FullRequest
import com.detectany.collector.Round
import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.AndroidLocalV3
import com.detectany.protocol.v1.PlanItem
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.Limits
import com.detectany.protocol.Wire
import com.detectany.protocol.v1.ExecutionStatus
import com.detectany.protocol.v1.SessionGrant
import com.google.protobuf.ByteString
import java.util.EnumMap
import java.util.concurrent.Callable
import java.util.concurrent.Semaphore

/**
 * One trusted, local L2 configuration. Readers must be thread-safe and create fresh snapshots.
 * The host authenticates the grant and supplies trusted time. Never register readers from a frame.
 */
class FullCollectorSdk(private val configuration: Int, readers: Map<Slot, Reader>) : AutoCloseable {
    enum class Status { OK, REJECTED, DUPLICATE, BUSY, CLOSED, TIMEOUT, CANCELLED, UNAVAILABLE }
    class Result internal constructor(val status: Status, val request: ByteString? = null)

    fun interface Reader {
        /** Return the selected slot's protobuf sample. Throw SecurityException for a denied read. */
        fun read(): Snapshot
    }

    internal class PropertyReader(val sample: (Boolean) -> Snapshot) : Reader {
        override fun read() = sample(false)
    }

    /** A local table must not be reused under a different grant configuration. */
    internal interface ConfiguredReader : Reader {
        val configuration: Int
    }

    class Snapshot @JvmOverloads constructor(
        bytes: ByteArray, groups: List<Int> = emptyList(), domains: List<Int> = emptyList(),
        shared: List<Boolean> = emptyList(),
    ) {
        init {
            require(bytes.size in 1..1024 && groups.size <= 64 && domains.size <= 64 && shared.size <= 64)
        }
        internal val data = bytes.copyOf()
        internal val groups = groups.toList()
        internal val domains = domains.toList()
        internal val shared = shared.toList()
    }

    private val plan = AndroidFullV1.plan(configuration)
    private val local = EnumMap<Slot, Reader>(Slot::class.java).apply {
        require(readers.isNotEmpty())
        for ((slot, reader) in readers) {
            if (reader is ConfiguredReader) require(reader.configuration == configuration)
            put(requireNotNull(slot), requireNotNull(reader))
        }
    }
    private val runner = BoundedRunner()
    private val window = ScanWindow()
    private val callers = Semaphore(2)
    @Volatile private var closed = false

    /** Per-call state only. Future completion publishes group metadata to the assembling thread. */
    private class Work(val slot: Slot, val reader: Reader) : Callable<ByteArray> {
        var snapshot: Snapshot? = null
        var denied = false

        override fun call(): ByteArray = try {
            reader.read().also { snapshot = it }.data
        } catch (e: SecurityException) {
            denied = true
            throw e
        }

        fun item(localV3: Boolean): PlanItem = if (localV3) AndroidLocalV3.ITEMS[slot.ordinal] else slot.item

        fun task(localV3: Boolean): Round.Slot {
            val lane = when (slot) {
                Slot.VIRTUAL, Slot.POSTURE, Slot.SCREEN, Slot.APPS -> Round.Lane.PLATFORM
                Slot.CODE, Slot.BEHAVIOR, Slot.INSTRUMENT -> Round.Lane.CPU
                else -> Round.Lane.IO
            }
            return Round.Slot(item(localV3), lane, 1024, emptySet(), this)
        }
    }

    /** One local worker-thread scan. The host retains control over the returned envelope. */
    fun collectLocal(): LocalCollection<Status> = collectLocal(false)

    /** Explicit offline profile 2601. Use CollectionDecoder.localFull for this envelope. */
    fun collectLocalWithAreaCoverage(): LocalCollection<Status> = collectLocal(true)

    private fun collectLocal(localV3: Boolean): LocalCollection<Status> {
        val round = if (localV3) {
            require(configuration == AndroidLocalV3.VERSION.configVersion)
            LocalRound(AndroidLocalV3.VERSION, AndroidLocalV3.ITEMS)
        } else LocalRound(plan, AndroidFullV1.ITEMS)
        val start = System.nanoTime()
        val result = collect(round.id, round.grant, round.frame, round.grant.issuedAtMs, round.window, localV3)
        val elapsed = (System.nanoTime() - start) / 1000L
        return round.finish(result.status, result.request, elapsed)
    }

    /** Blocking worker call. An OK result guarantees a request, never a coverage level. */
    fun collect(requestId: ByteString, authorized: SessionGrant, response: ByteArray, nowMs: Long): Result =
        collect(requestId, authorized, response, nowMs, window, false)

    private fun collect(requestId: ByteString, authorized: SessionGrant, response: ByteArray,
                        nowMs: Long, claims: ScanWindow, localV3: Boolean): Result {
        if (closed) return Result(Status.CLOSED)
        if (!callers.tryAcquire()) return Result(Status.BUSY)
        return try {
            run(requestId, authorized, response, nowMs, claims, localV3)
        } catch (e: Refused) {
            Result(Status.valueOf(e.status.name))
        } catch (_: IllegalArgumentException) {
            Result(Status.REJECTED)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            Result(Status.CANCELLED)
        } finally {
            callers.release()
        }
    }

    private fun run(id: ByteString, grant: SessionGrant, response: ByteArray, now: Long,
                    claims: ScanWindow, localV3: Boolean): Result {
        val start = System.nanoTime()
        val request = if (localV3) FullRequest.localFull(id, grant, now) else FullRequest(id, grant, configuration, now)
        require(Wire.grant(response, false, Limits.PILOT, id, grant).hasGrant())
        val budget = (grant.issuedAtMs + grant.deadlineMs - now) * 1_000_000L
        fun stop(): Status? = when {
            closed -> Status.CLOSED
            Thread.currentThread().isInterrupted -> Status.CANCELLED
            System.nanoTime() - start !in 0 until budget -> Status.TIMEOUT
            else -> null
        }
        val work = local.mapValues { (slot, reader) ->
            if (localV3 && slot == Slot.PROPERTIES && reader is PropertyReader)
                Work(slot, Reader { reader.sample(true) })
            else Work(slot, reader)
        }
        val items = work.values.map { it.item(localV3) }
        val tasks = work.values.map { it.task(localV3) }
        stop()?.let { return Result(it) }
        claims.claim(grant.scanId, grant.expiresAtMs, now)
        val expected = if (localV3) AndroidLocalV3.VERSION else plan
        val results = runner.run(Round(expected, grant.plan, tasks, items, System::nanoTime, start, budget))
        stop()?.let { return Result(it) }
        var captured = false
        for (slot in Slot.values()) {
            val task = work[slot]
            if (task == null) {
                request.gap(slot, ExecutionStatus.NOT_CONFIGURED)
                continue
            }
            val outcome = results.getValue(slot.item.itemId)
            when (outcome.state) {
                BoundedRunner.State.READY -> {
                    val value = checkNotNull(task.snapshot)
                    request.add(slot, outcome.bytes(), value.groups, value.domains, value.shared)
                    captured = true
                }
                BoundedRunner.State.BUSY -> return Result(Status.BUSY)
                BoundedRunner.State.TIMEOUT -> return Result(Status.TIMEOUT)
                BoundedRunner.State.CANCELLED -> return Result(if (closed) Status.CLOSED else Status.CANCELLED)
                else -> request.gap(slot, if (task.denied) ExecutionStatus.PERMISSION_DENIED else ExecutionStatus.FAILED)
            }
        }
        if (!captured) return Result(Status.UNAVAILABLE)
        val elapsed = System.nanoTime() - start
        if (elapsed !in 0 until budget) return Result(Status.TIMEOUT)
        val bytes = request.finish(now + elapsed / 1_000_000L)
        // Check the same aggregate payload reservation as the host before handing bytes to a caller.
        val blocks = Wire.fullBlocks(bytes, id, grant)
        require(blocks.size == grant.itemsCount && blocks.values.none { it == null })
        val result = Result(Status.OK, ByteString.copyFrom(bytes))
        return stop()?.let { Result(it) } ?: result
    }

    override fun close() {
        closed = true
        runner.close()
    }
}
