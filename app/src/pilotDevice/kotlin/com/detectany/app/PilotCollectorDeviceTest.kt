package com.detectany.app

import com.detectany.sdk.internal.DeviceCollector

import android.os.Bundle
import android.os.Debug
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collector.BoundedRunner
import com.detectany.collector.quickCpuSample
import com.detectany.data.signature.*
import com.detectany.engine.AcceptedFacts
import com.detectany.engine.Ingress
import com.detectany.engine.PilotPlan
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assume.assumeNotNull
import org.junit.Test
import org.junit.Assert.*

class PilotCollectorDeviceTest {
    @Test fun quickCpuBreakdown() {
        val args = InstrumentationRegistry.getArguments()
        org.junit.Assume.assumeTrue(args.getString("perfCpu") == "true")
        val load = args.getString("perfLoad")
        val index = args.getString("perfIndex")!!.toInt()
        require(load in listOf("idle", "busy") && index in 0..9)
        val inst = InstrumentationRegistry.getInstrumentation()
        check("risk-apps.json" !in checkNotNull(inst.targetContext.assets.list("")))
        check(BuildConfig.DA_SIGNATURE_PUBKEY_B64.isEmpty() && BuildConfig.DA_SIGNATURE_UPDATE_URL.isEmpty())
        val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY)).targets
        val ready = CountDownLatch(1)
        val worker = if (load == "busy") thread {
            val start = System.nanoTime()
            ready.countDown()
            while (!Thread.currentThread().isInterrupted && System.nanoTime() - start < 30_000_000_000L) Unit
        } else null
        try {
            if (worker != null) check(ready.await(2, TimeUnit.SECONDS))
            val rows = BoundedRunner().use { runner ->
                List(11) { n -> "$n," + quickCpuSample(local, runner, Debug::threadCpuTimeNanos) }
            }
            val valid = worker == null || worker.isAlive
            inst.sendStatus(0, Bundle().apply {
                putString("quickCpuUs", "$load $index $valid ${rows.joinToString(" ")}")
            })
        } finally {
            worker?.interrupt()
            worker?.join(1000)
        }
    }

    @Test fun quickStageBreakdown() {
        val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY)).targets
        BoundedRunner().use { runner ->
            val samples = List(11) { measureQuickStages(local, runner) }
            InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply {
                putString("quickStagesUs", samples.joinToString(" "))
            })
        }
    }

    /** D7 diagnostic. Only the client work from a provisioned target table to request bytes. */
    @Test fun measureClient() {
        val load = InstrumentationRegistry.getArguments().getString("clientLoad")
        assumeNotNull(load)
        require(load == "idle" || load == "busy")
        val inst = InstrumentationRegistry.getInstrumentation()
        check("risk-apps.json" !in requireNotNull(inst.targetContext.assets.list("")))
        check(BuildConfig.DA_SIGNATURE_PUBKEY_B64.isEmpty() && BuildConfig.DA_SIGNATURE_UPDATE_URL.isEmpty())
        val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY)).targets
        val condition = checkNotNull(local.conditions.single { it.second != null }.second)
        val started = CountDownLatch(1)
        val worker = if (load == "busy") thread {
            val end = SystemClock.elapsedRealtime() + 30_000
            started.countDown()
            while (!Thread.currentThread().isInterrupted && SystemClock.elapsedRealtime() < end) Unit
        } else null
        var pool: BoundedRunner? = null
        fun allocated() = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull() ?: -1L
        try {
            if (worker != null) check(started.await(2, TimeUnit.SECONDS))
            val samples = List(21) {
                val round = PilotRound(1, 2, 3, 4)
                val grant = round.grant
                val request = round.plan.request
                val response = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
                    .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray()
                val before = allocated()
                val start = SystemClock.elapsedRealtimeNanos()
                val runner = pool ?: BoundedRunner().also { pool = it }
                val client = DeviceCollector(grant, local.paths, local.properties, condition, runner)
                val envelope = client.collect(request, response, 10)
                val collected = SystemClock.elapsedRealtimeNanos()
                val bytes = EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
                    .setSessionId(grant.sessionId).setChallenge(grant.challenge)
                    .setEnvelope(ByteString.copyFrom(envelope)).build().toByteArray()
                val end = SystemClock.elapsedRealtimeNanos()
                val after = allocated()
                val delta = if (before >= 0 && after >= before) after - before else -1L
                val accepted = Ingress.validate(bytes, round.plan)
                check(accepted.items.size == 4 && accepted.items.all {
                    it.status == AcceptedFacts.Status.OK || it.status == AcceptedFacts.Status.PARTIAL
                })
                listOf((end-start)/1000, (collected-start)/1000, (end-collected)/1000,
                    delta, envelope.size, bytes.size, accepted.coverage.name).joinToString(",")
            }
            check(worker == null || worker.isAlive)
            inst.sendStatus(0, Bundle().apply { putString("clientSamples", samples.joinToString(" ")) })
        } finally {
            pool?.close()
            worker?.interrupt()
            worker?.join(1000)
        }
    }

    @Test fun reorderedGrantProducesOneBoundRequest() {
        val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY)).targets
        val round = PilotRound(4, 3, 2, 1)
        val request = round.plan.request
        val grant = round.grant
        val response = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
            .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray()
        BoundedRunner().use { runner ->
            val client = DeviceCollector(grant, local.paths, local.properties,
                checkNotNull(local.conditions.single { it.second != null }.second), runner)
            val bytes = client.collectRequest(request, response, 10)
            val accepted = Ingress.validate(bytes, PilotPlan(request, grant, 10, emptySet()))
            assertEquals(listOf(4, 3, 2, 1), accepted.items.map { it.capability })
            check(accepted.items.all { it.status == AcceptedFacts.Status.OK || it.status == AcceptedFacts.Status.PARTIAL })
            assertThrows(IllegalArgumentException::class.java) { client.collect(request, response, 10) }
        }
    }

    @Test fun pureCollectionReturnsBoundedEnvelopeOnly() {
        val context = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val lists = if ("risk-apps.json" in requireNotNull(context.assets.list("")))
            context.assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
        else LocalAppLists.EMPTY
        val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, lists)).targets
        val round = PilotRound(1,2,3,4)
        val grant = round.grant
        val request = round.plan.request
        val response = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
            .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray()
        BoundedRunner().use { runner ->
            val client = DeviceCollector(grant,local.paths,local.properties,
                checkNotNull(local.conditions.single { it.second != null }.second),runner)
            val bytes = client.collect(request,response,10)
            val evaluation = EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
                .setSessionId(grant.sessionId).setChallenge(grant.challenge).setEnvelope(ByteString.copyFrom(bytes))
            val accepted = Ingress.validate(evaluation.build().toByteArray(),round.plan)
            check(accepted.items.size == 4 && accepted.items.none { it.status.name == "INVALID" })
            assertThrows(IllegalArgumentException::class.java) { client.collect(request,response,10) }
        }
    }
}
