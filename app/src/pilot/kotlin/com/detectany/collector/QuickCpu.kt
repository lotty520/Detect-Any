package com.detectany.collector

import com.detectany.app.Targets
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.NativePlatform
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Limits
import com.detectany.protocol.Wire
import com.detectany.protocol.v1.ObservationBlock
import com.detectany.sdk.LocalRound
import com.detectany.sdk.QuickCollectorSdk
import com.detectany.sdk.internal.DeviceProjection
import com.detectany.sdk.internal.QuickRead
import com.detectany.sdk.internal.Sample
import com.google.protobuf.ByteString
import java.util.concurrent.Callable

/** One white-box sample. Only wall timestamps can be compared across threads. */
internal class QuickCpu(private val cpu: () -> Long, private val wall: () -> Long = System::nanoTime) {
    enum class Stage { AUTH, GRANT, NATIVE, PREPARE, RUN, ENCODE, FINISH, PATH, PROPERTY, READ, PROJECT }
    private class Stamp(val wall: Long, val cpu: Long, val thread: Thread)
    private class Span(val start: Stamp, val end: Stamp) {
        init {
            check(start.thread === end.thread && end.wall >= start.wall && end.cpu >= start.cpu)
        }
        fun pair() = "${(end.wall - start.wall) / 1000},${(end.cpu - start.cpu) / 1000}"
    }

    private fun stamp() = Stamp(wall(), cpu().also { check(it >= 0) }, Thread.currentThread())
    // Disjoint worker slots. Caller consumes these only after both Future.get calls.
    private val spans = arrayOfNulls<Span>(Stage.values().size)
    private var firstRead: Stamp? = null
    private var lastRead: Stamp? = null

    fun <T> time(stage: Stage, block: () -> T): T {
        val start = stamp()
        try {
            return block()
        } finally {
            check(spans[stage.ordinal] == null)
            spans[stage.ordinal] = Span(start, stamp())
        }
    }

    fun read(key: String, source: (String) -> Sample): Sample {
        if (firstRead == null) firstRead = stamp()
        return try { source(key) } finally { lastRead = stamp() }
    }

    // Inspect only this project's test copy of the slot. Leave production callbacks untouched.
    fun timed(slot: Round.Slot): Round.Slot {
        val stage = when (slot.local.capabilityId) {
            AndroidQuickV1.PATH -> Stage.PATH
            AndroidQuickV1.TARGET -> Stage.PROPERTY
            else -> error("Unexpected L1 task")
        }
        @Suppress("UNCHECKED_CAST")
        val original = observe.get(slot) as Callable<List<ObservationBlock>>
        return Round.Slot.blocks(slot.outputs, slot.lane, slot.maxBytes, slot.requires) {
            time(stage) { original.call() }
        }
    }

    fun summary(): String {
        fun span(s: Stage) = checkNotNull(spans[s.ordinal])
        val run = span(Stage.RUN)
        val path = span(Stage.PATH)
        val property = span(Stage.PROPERTY)
        val first = checkNotNull(firstRead)
        val last = checkNotNull(lastRead)
        check(first.wall >= property.start.wall && first.thread === property.start.thread)
        spans[Stage.READ.ordinal] = Span(first, last)
        spans[Stage.PROJECT.ordinal] = Span(last, property.end)
        val offsets = listOf(path.start.wall - run.start.wall, property.start.wall - run.start.wall,
            run.end.wall - maxOf(path.end.wall, property.end.wall))
        check(offsets.all { it >= 0 })
        return Stage.values().joinToString(",") { span(it).pair() } + "," +
            offsets.joinToString(",") { (it / 1000).toString() }
    }

    private companion object {
        val observe = Round.Slot::class.java.getDeclaredField("observe").apply { isAccessible = true }
    }
}

internal fun quickCpuSample(local: Targets, runner: BoundedRunner, cpu: () -> Long): String {
    val timing = QuickCpu(cpu)
    val round = timing.time(QuickCpu.Stage.AUTH) { LocalRound(AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS) }
    val grant = round.grant
    val start = System.nanoTime()
    val budget = grant.deadlineMs.toLong() * 1_000_000L
    timing.time(QuickCpu.Stage.GRANT) {
        check(Wire.grant(round.frame, false, Limits.PILOT, round.id, grant).hasGrant())
        round.window.claim(grant.scanId, grant.expiresAtMs, grant.issuedAtMs)
    }
    check(System.nanoTime() - start < budget)
    timing.time(QuickCpu.Stage.NATIVE) { NativePlatform.ensureLoaded() }
    val original = timing.time(QuickCpu.Stage.PREPARE) {
        QuickRead(grant.scanId, grant.plan, grant.itemsList, local.paths, local.properties,
            checkNotNull(local.conditions.single { it.second != null }.second), runner)
            .tasks(JniSyscallBackend, TriplePathExecutor.FileJavaStatView()) {
                timing.read(it, Sample::read)
            }
    }
    val slots = original.map(timing::timed)
    val blocks = timing.time(QuickCpu.Stage.RUN) {
        val results = runner.run(Round(grant.plan, grant.plan, slots, grant.itemsList, System::nanoTime, start, budget))
        val properties = grant.itemsList.single { it.capabilityId == AndroidQuickV1.TARGET }.itemId
        grant.itemsList.map { item ->
            val outcome = results.getValue(if (item.capabilityId == AndroidQuickV1.PATH) item.itemId else properties)
            check(outcome.state == BoundedRunner.State.READY)
            outcome.blocks().single { it.itemId == item.itemId }
        }
    }
    val request = timing.time(QuickCpu.Stage.ENCODE) {
        ByteString.copyFrom(DeviceProjection(grant).encodeRequest(round.id, blocks))
    }
    val elapsed = System.nanoTime() - start
    check(elapsed in 0 until budget)
    val result = timing.time(QuickCpu.Stage.FINISH) {
        round.finish(QuickCollectorSdk.Status.OK, request, elapsed / 1000)
    }
    check(result.planned == 4 && result.payloads == blocks.count { it.hasPayload() } && result.envelope != null)
    return timing.summary() + "," + blocks.joinToString(".") { it.statusValue.toString() }
}
