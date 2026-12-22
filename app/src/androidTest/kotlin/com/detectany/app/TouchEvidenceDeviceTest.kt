package com.detectany.app

import android.os.Build
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.screenshare.InputEventMonitor
import com.detectany.core.model.Confidence
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises delivery and reporting with flagged fixtures, without granting overlay permissions. */
@RunWith(AndroidJUnit4::class)
class TouchEvidenceDeviceTest {
    @Test fun flaggedTouchesReachOneWeakFindingAndExpireOnStop() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = ScanOrchestrator(context)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                InputEventMonitor.reset()
                val down = SystemClock.uptimeMillis() - 100
                val properties = MotionEvent.PointerProperties().apply {
                    id = 0
                    toolType = MotionEvent.TOOL_TYPE_FINGER
                }
                val coords = MotionEvent.PointerCoords().apply {
                    x = 10f
                    y = 10f
                    pressure = 1f
                }
                fun dispatch(action: Int, offset: Long, flags: Int) {
                    val event = MotionEvent.obtain(
                        down, down + offset, action, 1, arrayOf(properties), arrayOf(coords),
                        0, 0, 1f, 1f, 1, 0, InputDevice.SOURCE_TOUCHSCREEN, flags,
                    )
                    try {
                        activity.dispatchTouchEvent(event)
                    } finally {
                        event.recycle()
                    }
                }
                dispatch(MotionEvent.ACTION_DOWN, 0, 0x801)
                dispatch(MotionEvent.ACTION_MOVE, 20, 1)
                dispatch(MotionEvent.ACTION_MOVE, 40, 2)
                dispatch(MotionEvent.ACTION_CANCEL, 60, 0)
                assertEquals(0.25f, InputEventMonitor.snapshot().accessibilityRatio, 0.001f)
            }
            val report = scanner.scan(ScanTier.L2)
            assertTrue("Foreground debugging must not imply remote control", report.verdict.evidenceVector.none {
                it == "screenshare.adb_enabled" || it == "screenshare.adb_session"
            })
            val finding = report.collectorResults.flatMap { it.findings }.single { it.ruleId == "overlay.touch_obscured" }
            assertEquals(Confidence.C, finding.confidence)
            assertEquals("20", finding.raw["directDurationMs"])
            assertEquals(if (Build.VERSION.SDK_INT >= 29) "1" else "0", finding.raw["partialEvents"])
            assertTrue(ReportPresenter.present(report).findings.any { it.ruleId == finding.ruleId && it.raw == finding.raw })
        }
        assertEquals(0, InputEventMonitor.snapshot().total)
    }
}
