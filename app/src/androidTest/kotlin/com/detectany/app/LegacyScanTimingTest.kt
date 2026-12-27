package com.detectany.app

import android.os.Bundle
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.data.signature.BundledSignatureDb
import org.junit.Assume.assumeNotNull
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Explicitly invoked by the host benchmark. Never log reports or observation values. */
@RunWith(AndroidJUnit4::class)
class LegacyScanTimingTest {
    @Test fun measure() {
        val args = InstrumentationRegistry.getArguments()
        val mode = args.getString("legacyLoad")
        assumeNotNull(mode)
        require(mode == "idle" || mode == "busy")
        val tier = ScanTier.valueOf(requireNotNull(args.getString("legacyTier")))
        require(tier == ScanTier.L1 || tier == ScanTier.L2)
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        check(BuildConfig.DA_SIGNATURE_PUBKEY_B64.isEmpty() && BuildConfig.DA_SIGNATURE_UPDATE_URL.isEmpty())
        check("risk-apps.json" !in requireNotNull(context.assets.list("")))

        // One bounded competitor. "Idle" means no added load, not an idle OS.
        val started = CountDownLatch(1)
        val worker = if (mode == "busy") thread(name = "BenchmarkLoad") {
            val stop = SystemClock.elapsedRealtime() + 30_000
            started.countDown()
            while (!Thread.currentThread().isInterrupted && SystemClock.elapsedRealtime() < stop) {
                // Limit synthetic contention to this worker.
            }
        } else null
        try {
            if (worker != null) check(started.await(2, TimeUnit.SECONDS))
            val start = SystemClock.elapsedRealtimeNanos()
            val scanner = ScanOrchestrator(context)
            val initUs = (SystemClock.elapsedRealtimeNanos() - start) / 1000
            val samples = List(6) {
                val before = SystemClock.elapsedRealtimeNanos()
                val report = scanner.scan(tier)
                val scanUs = (SystemClock.elapsedRealtimeNanos() - before) / 1000
                val timeouts = report.coverage.collectors.count { it.reason == ScanCoverage.Reason.TIMEOUT }
                check(report.coverage.planValid)
                check(report.coverage.collectors.map { it.id }.toSet() == ScanOrchestrator.expectedCollectors(tier))
                "$scanUs,$timeouts,${report.coverage.state}"
            }
            check(worker == null || worker.isAlive) { "Load ended before measurement" }
            val db = scanner.signatureSnapshot()
            check(db == BundledSignatureDb.db)
            val snapshot = "${db.version},${BundledRuleSet.ruleSet.version}"
            inst.sendStatus(0, Bundle().apply {
                putString("legacyTiming", "$tier $mode $snapshot $initUs ${samples.joinToString(" ")}")
            })
        } finally {
            worker?.interrupt()
            worker?.join(1000)
            check(worker == null || !worker.isAlive)
        }
    }
}
