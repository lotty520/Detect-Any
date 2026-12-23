package com.detectany.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import com.detectany.collectors.virtualenv.RuntimeIdentityMonitor
import com.detectany.identity.review
import org.junit.Assert.assertTrue
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in AV-NFR-001 measurement. Report all attempts, including missing or late samples. */
class ContainerTimingTest {
    @Test fun measureL2() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("containerTiming") == "1")
        val runner = InstrumentationRegistry.getInstrumentation()
        val scanner = ScanOrchestrator(runner.targetContext)
        repeat(2) { scanner.scan(ScanTier.L2) }
        val samples = List(20) {
            val report = scanner.scan(ScanTier.L2)
            val row = report.coverage.collectors.single { it.id == CollectorId.C10_VIRTUAL_ENV }
            if (row.status != ScanCoverage.Status.OK) row.reason.name
            else report.collectorResults.single { it.collector == row.id }.meta["elapsedMs"]
                ?.toLongOrNull()?.toString() ?: "MISSING"
        }
        runner.sendStatus(2, Bundle().apply { putString("containerTiming", samples.joinToString(",")) })
        assertEquals(20, samples.count { it.toLongOrNull() != null })
    }

    /** Run alone with -e identityTiming 1 on the designated device. */
    @Test fun identityBudget() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("identityTiming") == "1")
        val runner = InstrumentationRegistry.getInstrumentation()
        val app = runner.targetContext.applicationContext as DetectAnyApp
        val scanner = app.scanOrchestrator
        fun foreground(): Activity? {
            var page: Activity? = null
            runner.runOnMainSync {
                page = ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED)
                    .filterIsInstance<MainActivity>().singleOrNull()
            }
            return page
        }
        fun send(group: String, value: String) = runner.sendStatus(2, Bundle().apply { putString(group, value) })
        fun sample(mode: String, enabled: Boolean): String {
            val page = foreground()
            if ((page == null) != (mode == "background")) return "WRONG_PAGE"
            if (mode == "switch") runner.runOnMainSync { page!!.recreate() }
            val report = scanner.scan(ScanTier.L2)
            val row = report.coverage.collectors.single { it.id == CollectorId.C10_VIRTUAL_ENV }
            if (row.status != ScanCoverage.Status.OK) return "C10_" + row.reason.name
            val meta = report.collectorResults.single { it.collector == row.id }.meta
            if (mode == "switch") {
                runner.waitForIdleSync()
                val next = foreground()
                if (next == null || next === page) return "NO_SWITCH"
            }
            if (enabled) {
                if (meta["ri.failure"] == "TIMEOUT") return "TIMEOUT"
                if (review(meta, 2) == null) return "NO_RESULT"
                if (mode == "background" && meta["ri.root.PAGE_CLASS"] != "NO_PAGE") return "STALE_PAGE"
                if (mode == "foreground" && (meta["ri.component"]?.startsWith("FULL ") != true ||
                    meta["ri.loader"]?.startsWith("FULL ") != true || meta["ri.root.PAGE_CONTEXT"] != "VALUE" ||
                    meta["ri.root.PAGE_CLASS"] != "VALUE" || foreground() !== page)) return "INCOMPLETE"
            } else if (meta.keys.any { it.startsWith("ri.") }) return "UNEXPECTED"
            return meta["elapsedMs"]?.toLongOrNull()?.toString() ?: "MISSING"
        }
        var passed = true
        runner.runOnMainSync { IdentityDebug.stop() }
        try {
            for (mode in listOf("background", "foreground", "switch")) {
                val times = mutableListOf<Pair<Double, Long>>()
                for (enabled in listOf(false, true)) {
                    var handle: AutoCloseable? = null
                    try {
                        if (enabled) runner.runOnMainSync { handle = RuntimeIdentityMonitor.install(app) }
                        if (mode != "background") {
                            runner.startActivitySync(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                            runner.waitForIdleSync()
                        }
                        val warm = List(2) { sample(mode, enabled) }
                        val all = List(20) { sample(mode, enabled) }
                        val sorted = all.mapNotNull { it.toLongOrNull() }.sorted()
                        send(mode + "_" + enabled, "warm=" + warm.joinToString() + " samples=" + all.joinToString())
                        if (sorted.size == 20 && warm.all { it.toLongOrNull() != null }) {
                            times.add((sorted[9] + sorted[10]) / 2.0 to sorted[18])
                        } else passed = false
                    } finally {
                        val page = foreground()
                        runner.runOnMainSync { page?.finish(); handle?.close() }
                        runner.waitForIdleSync()
                    }
                }
                if (times.size == 2) {
                    val median = times.last().first - times.first().first
                    val p95 = times.last().second - times.first().second
                    send(mode, "medianDeltaMs=" + median + " p95DeltaMs=" + p95)
                    if (median > 5 || p95 > 10) passed = false
                }
            }
        } finally {
            runner.runOnMainSync { IdentityDebug.install(app) }
        }
        assertTrue("Inspect all groups for errors, timeouts and timing regressions", passed)
    }
}
