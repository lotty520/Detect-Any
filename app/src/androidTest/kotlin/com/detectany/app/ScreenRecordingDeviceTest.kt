package com.detectany.app

import android.content.pm.ActivityInfo
import android.hardware.display.DisplayManager
import android.view.KeyEvent
import android.view.MotionEvent
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.Gravity
import android.view.WindowManager
import android.widget.TextView
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Requires a separately confirmed projection. The test cannot start or authorize one. */
class ScreenRecordingDeviceTest {
    private val runner = InstrumentationRegistry.getInstrumentation()
    private val app = runner.targetContext
    private val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, app.applicationInfo.targetSdkVersion, null, null)

    private fun withPage(block: (ActivityScenario<MainActivity>, DetectionEngine) -> Unit) {
        val engine = DetectionEngine(listOf(ScreenShareCollector(app)), RulesEngine(BundledRuleSet.ruleSet))
        try {
            ActivityScenario.launch(MainActivity::class.java).use { block(it, engine) }
            assertEquals(if (input.apiLevel >= 35) "UNKNOWN" else "UNSUPPORTED", checkReport(engine))
        } finally {
            engine.shutdown()
        }
    }

    private fun checkReport(engine: DetectionEngine, mirrorSample: Int = 0, watch: MirrorObservation? = null): String {
        val start = SystemClock.elapsedRealtime()
        val scan = engine.scan(input)
        val result = scan.collectorResults.single()
        assertEquals(CollectorResult.Status.OK, result.status)
        val state = requireNotNull(result.meta["screen.recording"])
        val expected = if (state == "VISIBLE") 1 else 0
        val rows = result.findings.filter { it.ruleId == "screenshare.recording_active" }
        assertEquals(expected, rows.size)
        rows.forEach { assertEquals(Confidence.C, it.confidence) }
        val risks = ReportPresenter.present(scan).riskTypes
        assertEquals(expected, risks.count { it.code == "R502" })
        assertTrue(risks.none { it.code == "R503" })
        if (watch != null) {
            val codes = listOf("R501", "R502", "R503", "R504")
            val hits = codes.map { code -> risks.count { it.code == code } }
            assertTrue(hits.all { it in 0..1 })
            val meta = result.meta
            val observed = watch.snapshot()
            val end = SystemClock.elapsedRealtime()
            val projection = readProjection()
            runner.sendStatus(2, Bundle().apply {
                putString("mirror", buildString {
                    append("n=$mirrorSample t=$start end=$end mp=$projection $observed")
                    for (key in listOf("recording", "endpoint", "input", "pointer", "route", "display", "location", "displays")) {
                        append(" $key=${meta["screen.$key"] ?: "UNKNOWN"}")
                    }
                    append(" events=${meta["inputEvents"]} risks=${hits.joinToString(",")}")
                    append(" score=${scan.verdict.riskScore}")
                })
            })
        }
        return state
    }

    // Instrumentation only. Never return an owner, task, UID or raw system dump.
    private fun readProjection(): String = try {
        val fd = runner.uiAutomation.executeShellCommand("dumpsys media_projection")
        ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().useLines(::projectionState)
    } catch (_: java.io.IOException) {
        "unknown"
    } catch (_: RuntimeException) {
        "unknown"
    }

    private fun hasProjection(): Boolean = when (readProjection()) {
        "active" -> true
        "idle" -> false
        else -> error("Unrecognized system projection state")
    }

    /** SS-FR-004: correlate with independently observed rendered frames, never with ADB alone. */
    @Test fun mirrorTrace() {
        val review = InstrumentationRegistry.getArguments().getString("recordingReview")
        assumeTrue(review == "mirror" || review == "mirror_recreate")
        val idle = InstrumentationRegistry.getArguments().getString("staticPage") == "1"
        fun observe(page: ActivityScenario<MainActivity>, engine: DetectionEngine, count: Int, title: String) {
            val watch = MirrorObservation()
            try {
                lateinit var label: TextView
                page.onActivity { activity ->
                    activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    label = object : TextView(activity) {
                        override fun onWindowFocusChanged(focused: Boolean) {
                            super.onWindowFocusChanged(focused)
                            if (!focused) watch.interrupt()
                        }
                        override fun onDetachedFromWindow() {
                            watch.interrupt()
                            super.onDetachedFromWindow()
                        }
                        override fun onTouchEvent(event: MotionEvent): Boolean {
                            if (event.actionMasked == MotionEvent.ACTION_DOWN) watch.press(false)
                            return true
                        }
                        override fun onKeyDown(code: Int, event: KeyEvent): Boolean {
                            if (event.repeatCount == 0) watch.press(true)
                            return true
                        }
                    }.apply {
                        gravity = Gravity.CENTER
                        textSize = 26f
                        isFocusableInTouchMode = true
                        text = "Detect-Any"
                    }
                    activity.setContentView(label)
                    label.requestFocus()
                }
                runner.waitForIdleSync()
                page.onActivity {
                    check(it.hasWindowFocus())
                    watch.start(requireNotNull(app.getSystemService(DisplayManager::class.java)))
                }
                repeat(count) { n ->
                    page.onActivity {
                        check(it === label.context && it.hasWindowFocus())
                        if (!idle) label.text = "Detect-Any\n$title · ${n + 1}"
                    }
                    checkReport(engine, n + 1, watch)
                    SystemClock.sleep(500)
                }
            } finally {
                watch.close()
            }
        }
        withPage { page, engine ->
            if (review == "mirror_recreate") {
                // NM-FR-001: a new Activity must never inherit the previous listener's counts.
                observe(page, engine, 19, "Before")
                page.recreate()
                runner.sendStatus(2, Bundle().apply { putString("mirrorPhase", "recreated") })
                observe(page, engine, 29, "After")
            } else {
                observe(page, engine, 48, "Mirror test")
            }
        }
    }

    @Test fun idleLifecycle() {
        assumeTrue(Build.VERSION.SDK_INT >= 35)
        // Run only with an independent no-projection baseline.
        assumeTrue(InstrumentationRegistry.getArguments().getString("recordingReview") == "idle")
        assertFalse(hasProjection())
        withPage { page, engine ->
            repeat(2) {
                assertEquals("NOT_VISIBLE", checkReport(engine))
                page.moveToState(Lifecycle.State.CREATED)
                assertEquals("UNKNOWN", checkReport(engine))
                page.moveToState(Lifecycle.State.RESUMED)
                page.recreate()
            }
            assertEquals("NOT_VISIBLE", checkReport(engine))
        }
    }

    @Test fun observeConsentWindow() {
        assumeTrue(Build.VERSION.SDK_INT >= 35)
        val mode = InstrumentationRegistry.getArguments().getString("recordingReview")
        assumeTrue(mode == "self" || mode == "other")
        withPage { page, engine ->
            val start = SystemClock.elapsedRealtime()
            var last = ""
            fun sample(phase: String): String {
                val state = checkReport(engine)
                val line = "$phase ${page.state} $state R502=${if (state == "VISIBLE") 1 else 0}"
                if (last != line) {
                    runner.sendStatus(2, Bundle().apply { putString("visibility", line) })
                    last = line
                }
                return state
            }
            page.onActivity { it.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
            assertEquals("NOT_VISIBLE", sample("ready"))
            if (mode == "other") {
                // External confirmation is mandatory. A quiet trace alone is not evidence.
                var leftPage = false
                var consecutive = 0
                var observed = false
                while (SystemClock.elapsedRealtime() - start < 180_000 && consecutive < 40) {
                    val state = sample("control")
                    assertNotEquals("VISIBLE", state)
                    if (page.state == Lifecycle.State.CREATED) leftPage = true
                    if (leftPage && page.state == Lifecycle.State.RESUMED) {
                        if (consecutive % 10 == 0) {
                            assertTrue("Missing active projection during control", hasProjection())
                            observed = true
                        }
                        assertEquals("NOT_VISIBLE", state)
                        consecutive++
                    } else consecutive = 0
                    SystemClock.sleep(500)
                }
                assertTrue("No independent projection observation", observed)
                assertEquals("No sustained foreground control", 40, consecutive)
                assertTrue("Projection ended during control", hasProjection())
                return@withPage
            }
            while (SystemClock.elapsedRealtime() - start < 150_000) {
                if (sample("consent") == "VISIBLE" && page.state == Lifecycle.State.RESUMED) break
                SystemClock.sleep(400)
            }
            assertEquals("VISIBLE", sample("active"))
            assertTrue("No active projection", hasProjection())
            page.recreate()
            assertEquals("VISIBLE", sample("recreated"))
            val initial = app.resources.configuration.orientation
            try {
                page.onActivity {
                    it.requestedOrientation = if (initial == android.content.res.Configuration.ORIENTATION_PORTRAIT)
                        ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE else ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
                }
                val deadline = SystemClock.elapsedRealtime() + 5000
                while (app.resources.configuration.orientation == initial && SystemClock.elapsedRealtime() < deadline) {
                    SystemClock.sleep(100)
                }
                runner.waitForIdleSync()
                assertNotEquals(initial, app.resources.configuration.orientation)
                assertEquals("VISIBLE", sample("rotated"))
            } finally {
                page.onActivity { it.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED }
                runner.waitForIdleSync()
            }
            page.moveToState(Lifecycle.State.CREATED)
            assertEquals("UNKNOWN", sample("background"))
            page.moveToState(Lifecycle.State.RESUMED)
            assertEquals("VISIBLE", sample("resumed"))
            val deadline = SystemClock.elapsedRealtime() + 90_000
            while (SystemClock.elapsedRealtime() < deadline) {
                if (sample("watch") == "NOT_VISIBLE" && page.state == Lifecycle.State.RESUMED) break
                SystemClock.sleep(400)
            }
            assertEquals("NOT_VISIBLE", sample("stopped"))
        }
    }
}
