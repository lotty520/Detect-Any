package com.detectany.app

import com.detectany.collector.BoundedRunner
import com.detectany.core.nativeplatform.*
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Limits
import com.detectany.protocol.Wire
import com.detectany.protocol.v1.EvaluationRequest
import com.detectany.sdk.LocalCollection
import com.detectany.sdk.LocalRound
import com.detectany.sdk.QuickCollectorSdk
import com.detectany.sdk.internal.DeviceProjection
import com.detectany.sdk.internal.QuickRead
import com.detectany.sdk.internal.Sample
import com.google.protobuf.ByteString

/** White-box diagnostic only. Each elapsed interval includes all overlapping work inside it. */
internal class QuickStages(private val now: () -> Long = System::nanoTime) : AutoCloseable {
    enum class Phase {
        AUTHORIZATION, GRANT_CHECK, DISPATCH_READ_PROJECT, ENCODE,
        REFERENCE_PARSE, REFERENCE_SUBMISSION, REFERENCE_RESULT, VERIFY_FINISH
    }
    private val elapsed = LongArray(Phase.values().size) { -1 }
    private var next = 0

    fun <T> time(phase: Phase, call: () -> T): T {
        check(phase.ordinal == next)
        val start = now()
        try {
            return call()
        } finally {
            elapsed[next++] = (now() - start) / 1000
        }
    }

    fun summary(): String = elapsed.joinToString(",") { if (it < 0) "NA" else it.toString() }

    override fun close() {
        elapsed.fill(-1)
        next = -1
    }
}

// Each worker owns its markers. The caller reads them only after both futures succeed.
internal class QuickDispatch(private val now: () -> Long = System::nanoTime) {
    private val start = now()
    private var path: Long? = null
    private var first: Long? = null
    private var last: Long? = null

    fun observe(backend: SyscallBackend) = object : SyscallBackend by backend {
        override fun statSvc(path: String): StatOutcome {
            if (this@QuickDispatch.path == null) this@QuickDispatch.path = now()
            return backend.statSvc(path)
        }
    }

    fun property(key: String, read: (String) -> Sample): Sample {
        if (first == null) first = now()
        return try { read(key) } finally { last = now() }
    }

    fun joined(): String {
        val end = now()
        val p = checkNotNull(path)
        val a = checkNotNull(first)
        val b = checkNotNull(last)
        // Path start overlaps the property timeline. Tail includes projection and join.
        return listOf(p - start, a - start, b - a, end - b).joinToString(",") {
            check(it >= 0)
            (it / 1000).toString()
        }
    }
}

internal fun measureQuickStages(local: Targets, runner: BoundedRunner): String = QuickStages().use { stages ->
    val round = stages.time(QuickStages.Phase.AUTHORIZATION) {
        LocalRound(AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS)
    }
    val grant = round.grant
    val start = System.nanoTime()
    val budget = grant.deadlineMs.toLong() * 1_000_000L
    stages.time(QuickStages.Phase.GRANT_CHECK) {
        check(Wire.grant(round.frame, false, Limits.PILOT, round.id, grant).hasGrant())
        round.window.claim(grant.scanId, grant.expiresAtMs, grant.issuedAtMs)
    }
    val dispatch = QuickDispatch()
    val blocks = stages.time(QuickStages.Phase.DISPATCH_READ_PROJECT) {
        check(System.nanoTime() - start < budget)
        NativePlatform.ensureLoaded()
        QuickRead(grant.scanId, grant.plan, grant.itemsList, local.paths, local.properties,
            checkNotNull(local.conditions.single { it.second != null }.second), runner)
            .readUsing(start, budget, dispatch.observe(JniSyscallBackend), TriplePathExecutor.FileJavaStatView()) {
                dispatch.property(it, Sample::read)
            }
    }
    val breakdown = dispatch.joined()
    val request = stages.time(QuickStages.Phase.ENCODE) {
        ByteString.copyFrom(DeviceProjection(grant).encodeRequest(round.id, blocks))
    }
    val elapsed = System.nanoTime() - start
    check(elapsed in 0 until budget)
    stages.compareFinish(round, request, elapsed / 1000)
    stages.summary() + "," + breakdown
}

internal fun QuickStages.compareFinish(round: LocalRound, request: ByteString, elapsedUs: Long) {
    val grant = round.grant
    // M4: measure the old path in isolation. The last interval repeats work on the same
    // bytes for parity only. Never add it to the reference intervals or API timings.
    val envelope = time(QuickStages.Phase.REFERENCE_PARSE) {
        EvaluationRequest.parseFrom(request).envelope
    }
    val decoded = time(QuickStages.Phase.REFERENCE_SUBMISSION) {
        Wire.submission(request.toByteArray(), false, Limits.PILOT, round.id, AndroidQuickV1.PLATFORM, grant)
    }
    val reference = time(QuickStages.Phase.REFERENCE_RESULT) {
        val count = grant.itemsList.count {
            val block = checkNotNull(decoded[it.itemId])
            block.paths != null || block.properties != null
        }
        LocalCollection(QuickCollectorSdk.Status.OK, envelope, grant.itemsCount, count, request.size(), elapsedUs)
    }
    val result = time(QuickStages.Phase.VERIFY_FINISH) {
        round.finish(QuickCollectorSdk.Status.OK, request, elapsedUs)
    }
    check(result.status == reference.status && result.envelope == reference.envelope &&
        result.planned == reference.planned && result.payloads == reference.payloads &&
        result.requestBytes == reference.requestBytes && result.collectUs == reference.collectUs)
    check(result.planned == 4 && result.payloads in 1..4)
}
