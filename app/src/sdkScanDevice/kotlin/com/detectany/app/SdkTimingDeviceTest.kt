package com.detectany.app

import android.os.Bundle
import android.os.Debug
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.v1.CollectionEnvelope
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.QuickCollectorSdk
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assume.assumeNotNull
import org.junit.Test

/** Explicit offline benchmark. No screens, uploads, raw observations or exception strings. */
class SdkTimingDeviceTest {
    @Test fun local() {
        val args = InstrumentationRegistry.getArguments()
        val tier = args.getString("perfTier")
        assumeNotNull(tier)
        val load = args.getString("perfLoad")
        val index = args.getString("perfIndex")!!.toInt()
        require(tier in listOf("L1", "L2") && load in listOf("idle", "busy") && index in 0..9)
        val inst = InstrumentationRegistry.getInstrumentation()
        val app = inst.targetContext.applicationContext as DetectAnyApp
        check("risk-apps.json" !in checkNotNull(app.assets.list("")))
        check(BuildConfig.DA_SIGNATURE_PUBKEY_B64.isEmpty() && BuildConfig.DA_SIGNATURE_UPDATE_URL.isEmpty())
        val ready = CountDownLatch(1)
        val profile = args.getString("perfCpu") == "true"
        require(!profile || tier == "L1")
        val cpu = if (profile) mutableListOf<Long>() else null
        val timer = if (profile) SdkTiming(cpu = Debug::threadCpuTimeNanos) else SdkTiming()
        val rows = mutableListOf<String>()
        fun allocated() = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull() ?: -1L
        val worker = if (load == "busy") thread {
            val start = System.nanoTime()
            ready.countDown()
            while (!Thread.currentThread().isInterrupted && System.nanoTime() - start < 30_000_000_000L) Unit
        } else null
        try {
            if (worker != null) check(ready.await(2, TimeUnit.SECONDS))
            val start = System.nanoTime()
            val init = timer.measure<AutoCloseable> {
                if (tier == "L1") createOfflineQuickSdk() else createOfflineFullSdk(app)
            }
            cpu?.add(checkNotNull(init.cpuUs))
            init.value?.use { sdk ->
                for (n in 0..10) {
                    val before = if (n == 0) -1L else allocated()
                    val row = timer.measure(if (n == 0) start else null) {
                        when (sdk) {
                            is QuickCollectorSdk -> sdk.collectLocal()
                            is FullCollectorSdk -> sdk.collectLocalWithAreaCoverage()
                            else -> error("Unknown SDK")
                        }
                    }
                    val after = if (before < 0) -1L else allocated()
                    cpu?.add(checkNotNull(row.cpuUs))
                    val memory = if (before < 0 || after < before) -1L else after - before
                    val result = row.value
                    val state = row.failure ?: checkNotNull(result).status.toString()
                    // Coverage validation is outside both timers and never records a frame.
                    val envelope = result?.envelope
                    val blocks = envelope?.let { CollectionEnvelope.parseFrom(it).blocksList }
                    val coverage = blocks?.joinToString(".") { it.statusValue.toString() } ?: "-"
                    rows.add(listOf(n, state, row.elapsedUs, row.totalUs, result?.collectUs ?: -1,
                        result?.planned ?: -1, result?.payloads ?: -1, envelope?.size() ?: -1,
                        result?.requestBytes ?: -1, memory, coverage).joinToString(","))
                    if (Thread.currentThread().isInterrupted) break
                }
            }
            val valid = worker == null || worker.isAlive
            inst.sendStatus(0, Bundle().apply {
                cpu?.let { putString("sdkCpuUs", it.joinToString(",")) }
                putString("sdkPerf", "$tier $load $index $valid ${init.elapsedUs} ${init.failure ?: "OK"} ${rows.joinToString(" ")}")
            })
        } finally {
            worker?.interrupt()
            worker?.join(1000)
        }
    }
}
