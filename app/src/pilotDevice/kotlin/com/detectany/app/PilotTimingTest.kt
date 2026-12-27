package com.detectany.app

import com.detectany.sdk.internal.Sample
import com.detectany.sdk.internal.properties

import android.os.*
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.data.signature.*
import com.detectany.engine.*
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Test
import org.junit.Assume.assumeNotNull

/** Explicit measurement only. A single caller creates fresh collectors before each scan. */
class PilotTimingTest {
    private lateinit var paths: PathCapture
    private lateinit var props: PropertyCapture

    private fun wrap(original: Collector) = object : Collector {
        override val id = original.id
        override fun collect(input: ScanInput): CollectorResult = when {
            input.tier != ScanTier.L1 -> original.collect(input)
            id == CollectorId.C1_PATH -> paths.collect(input)
            id == CollectorId.C3_PROPERTY -> props.collect(input)
            else -> original.collect(input)
        }
    }

    @Test fun paired() {
        val args = InstrumentationRegistry.getArguments()
        val enabled = args.getString("shadow")
        assumeNotNull(enabled)
        val tier = ScanTier.valueOf(checkNotNull(args.getString("tier")))
        val load = args.getString("load")
        check(enabled == "0" || enabled == "1")
        check(load == "idle" || load == "busy")
        check(tier == ScanTier.L1 || tier == ScanTier.L2)
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        check("risk-apps.json" !in requireNotNull(context.assets.list("")))
        check(BuildConfig.DA_SIGNATURE_PUBKEY_B64.isEmpty() && BuildConfig.DA_SIGNATURE_UPDATE_URL.isEmpty())
        val started = CountDownLatch(1)
        val worker = if (load == "busy") thread {
            val stop = SystemClock.elapsedRealtime() + 30_000
            started.countDown()
            while (!Thread.currentThread().isInterrupted && SystemClock.elapsedRealtime() < stop) Unit
        } else null
        fun us() = SystemClock.elapsedRealtimeNanos()/1000
        fun allocated(unit: String) = Debug.getRuntimeStat("art.gc.$unit-allocated")?.toLongOrNull() ?: -1L
        fun delta(a: Long, b: Long) = if (a < 0 || b < a) -1L else b - a
        try {
            if (worker != null) check(started.await(2,TimeUnit.SECONDS))
            val start = us()
            val active = enabled == "1" && tier == ScanTier.L1
            val scanner = if (active) ScanOrchestrator(context,::wrap) { error("L1 only") }
                else ScanOrchestrator(context)
            val plan = if (active) checkNotNull(QuickPlan.bind(scanner.signatureSnapshot(),LocalAppLists.EMPTY)) else null
            val init = us()-start
            check(scanner.signatureSnapshot().version == 26L)
            val measurements = List(6) {
                val timings = ScanOrchestrator.ScanTimings()
                val objects = allocated("objects")
                val alloc = allocated("bytes")
                val before = us()
                if (plan != null) {
                    paths = PathCapture(plan.entries.paths,JniSyscallBackend,TriplePathExecutor.FileJavaStatView())
                    props = PropertyCapture(plan.entries.properties) { Sample.read(it) }
                }
                val scan = scanner.scan(tier, timings)
                val collected = us()
                var encode = 0L
                var ingress = 0L
                var strategy = 0L
                var output = 0L
                var size = 0
                var grant = 0L
                if (plan != null) props.consume { first, extra, second ->
                    val round = PilotRound(1,2,3,4)
                    val write = us()
                    grant = write - collected
                    val blocks = round.properties(first,extra,second,checkNotNull(plan.targets.conditions.single { it.second != null }.second))
                    val bytes = round.encode(round.paths(paths.rows), *blocks.toTypedArray())
                    val encoded = us()
                    val facts = Ingress.validate(bytes,round.plan)
                    val admitted = us()
                    val decision = evaluate(facts)
                    val scored = us()
                    SummaryFormatter().format(decision,SummaryFormatter.Access.BUSINESS_V1)
                    output = us()-scored
                    strategy = scored-admitted
                    ingress = admitted-encoded
                    encode = encoded-write
                    size = bytes.size
                }
                val total = us()-before
                val memory = delta(alloc, allocated("bytes"))
                val allocations = delta(objects, allocated("objects"))
                // Outside the timed window. VmHWM is a process lifetime high-water mark.
                val status = File("/proc/self/status").readLines()
                fun stat(key: String) = status.firstOrNull { it.startsWith(key) }
                    ?.substringAfter(':')?.trim()?.substringBefore(' ')?.toLongOrNull() ?: -1L
                check(scan.coverage.planValid)
                check(scan.coverage.collectors.map { it.id }.toSet() == ScanOrchestrator.expectedCollectors(tier))
                val failed = scan.coverage.collectors.count { it.reason.name == "TIMEOUT" }
                val complete = failed == 0 && timings.tasks.completed == scan.collectorResults.size
                listOf(total, collected-before, encode, ingress, strategy, output, size, memory, failed,
                    timings.guardNs / 1000, if (complete) timings.tasks.maxQueueNs / 1000 else -1L,
                    if (complete) timings.tasks.maxExecutionNs / 1000 else -1L, grant,
                    stat("VmHWM:"), stat("Threads:"), allocations,
                    if (scan.coverage.state.name == "INCOMPLETE") 1 else 0,
                    if (scan.coverage.state.name == "LIMITED") 1 else 0).joinToString(",")
            }
            check(worker == null || worker.isAlive)
            inst.sendStatus(0,Bundle().apply {
                putString("paired", "$tier $load $enabled $init ${measurements.joinToString(" ")}")
            })
        } finally {
            worker?.interrupt()
            worker?.join(1000)
        }
    }
}
