package com.detectany.app

import android.os.Build
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.TextView
import java.util.concurrent.atomic.AtomicInteger
import android.os.Bundle
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.collectors.screenshare.SelfDisplayTracker
import com.detectany.core.model.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VirtualDisplayTpTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion, null, null)
    private val collector = ScreenShareCollector(context)

    @Test fun ordinaryForegroundAndStop() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { assertTrue(it.window.decorView.isAttachedToWindow) }
            val result = collector.collect(input)
            assertEquals(CollectorResult.Status.OK, result.status)
            if (input.apiLevel < 35) {
                assertEquals("UNSUPPORTED", result.meta["screen.recording"])
                assertFalse(result.findings.any { it.ruleId == "screenshare.recording_active" })
            }
            if (input.apiLevel >= 29) assertEquals("UNAVAILABLE", result.meta["screen.endpoint"])
            assertEquals("DEFAULT", result.meta["screen.location"])
            assertFalse(result.findings.any { it.ruleId.startsWith("screenshare.virtual_display") })
            assertTrue(result.meta.keys.none { it.contains("displayId", true) })
        }
        val stopped = collector.collect(input)
        assertEquals("UNKNOWN", stopped.meta["screen.location"])
        assertEquals("UNKNOWN", stopped.meta["screen.pointer"])
    }

    @Test fun ambiguousOwnersDisablePointerAssociation() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val monitor = com.detectany.collectors.screenshare.InputEventMonitor
                val other = android.app.Activity()
                monitor.resume(other)
                try {
                    assertEquals("UNKNOWN", collector.collect(input).meta["screen.pointer"])
                } finally { monitor.pause(other) }
                assertEquals("INSUFFICIENT", collector.collect(input).meta["screen.pointer"])
                monitor.pause(activity)
                assertEquals("UNKNOWN", collector.collect(input).meta["screen.pointer"])
                monitor.resume(activity)
            }
        }
    }

    @Test fun delayedFrameCannotPublishIntoNextScan() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val reads = AtomicInteger()
            val probe = ScreenShareCollector(object : android.content.ContextWrapper(context) {
                override fun getApplicationContext() = this
                override fun getSystemService(name: String): Any? {
                    if (name == android.content.Context.DISPLAY_SERVICE) reads.incrementAndGet()
                    return super.getSystemService(name)
                }
            })
            val handler = android.os.Handler(android.os.Looper.getMainLooper())
            val entered = java.util.concurrent.CountDownLatch(1)
            val resume = java.util.concurrent.CountDownLatch(1)
            handler.post {
                entered.countDown()
                resume.await(700, java.util.concurrent.TimeUnit.MILLISECONDS)
            }
            try {
                assertTrue(entered.await(2, java.util.concurrent.TimeUnit.SECONDS))
                val result = probe.collect(input)
                assertEquals("UNAVAILABLE", result.meta["screen.display"])
                assertFalse(result.findings.any { row -> row.ruleId.startsWith("screenshare.virtual_display") })
            } finally { resume.countDown() }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            assertEquals(0, reads.get())
            val resumed = scenario.state == androidx.lifecycle.Lifecycle.State.RESUMED
            val next = probe.collect(input)
            assertEquals("COMPLETE", next.meta["screen.display"])
            assertEquals(2, reads.get())
            if (resumed) {
                assertEquals("DEFAULT", next.meta["screen.location"])
            } else {
                // A locked screen can stop the page before this sample. Exercise the
                // explicit host registration separately from the automatic lifecycle.
                assertEquals("UNKNOWN", next.meta["screen.location"])
                scenario.onActivity { SelfDisplayTracker.update(it) }
                try {
                    assertEquals("DEFAULT", collector.collect(input).meta["screen.location"])
                } finally {
                    scenario.onActivity { SelfDisplayTracker.remove(it) }
                }
                assertEquals("UNKNOWN", collector.collect(input).meta["screen.location"])
            }
        }
    }

    /** Opt-in window for a separately observed operation. Never accept a ground-truth argument. */
    @Test fun authorizedObservation() {
        org.junit.Assume.assumeTrue(InstrumentationRegistry.getArguments().getString("screenReview") == "1")
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            val downs = AtomicInteger()
            val keys = AtomicInteger()
            scenario.onActivity { activity ->
                activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                activity.setContentView(object : TextView(activity) {
                    init {
                        text = "Detect-Any • Input review"
                        gravity = android.view.Gravity.CENTER
                        isFocusableInTouchMode = true
                        isFocusable = true
                    }
                    override fun onTouchEvent(event: MotionEvent): Boolean {
                        if (event.actionMasked == MotionEvent.ACTION_DOWN) downs.incrementAndGet()
                        return true
                    }
                    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
                        keys.incrementAndGet()
                        return true
                    }
                }.apply { requestFocus() })
            }
            instrumentation.waitForIdleSync()
            instrumentation.sendStatus(2, Bundle().apply { putString("page", "READY") })
            repeat(22) {
                SystemClock.sleep(1000)
                val result = collector.collect(input)
                assertEquals(CollectorResult.Status.OK, result.status)
                assertFalse(result.findings.any { it.category == Finding.Category.REMOTE_CONTROL })
                val meta = result.meta
                val posture = result.findings.singleOrNull { it.ruleId == "screenshare.virtual_display_posture" }
                val expected = meta["screen.location"] == "SECONDARY" && meta["screen.selfTool"] == "true" &&
                    meta["screen.association"] in setOf("NONE", "OTHER")
                assertEquals(expected, posture != null)
                if (posture != null) {
                    assertEquals(Confidence.C, posture.confidence)
                    assertEquals(setOf("basis", "calibrationV"), posture.raw.keys)
                }
                instrumentation.sendStatus(2, Bundle().apply {
                    for (key in listOf("recording", "location", "association", "displays", "route", "input", "pointer", "endpoint")) {
                        putString(key, meta["screen.$key"] ?: "UNKNOWN")
                    }
                    putString("receivedDowns", downs.get().toString())
                    putString("receivedKeys", keys.get().toString())
                    putString("events", meta["inputEvents"] ?: "UNKNOWN")
                    putString("posture", (posture != null).toString())
                })
            }
        }
    }
}
