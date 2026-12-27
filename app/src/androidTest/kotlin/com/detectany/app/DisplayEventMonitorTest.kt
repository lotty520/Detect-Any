package com.detectany.app

import android.hardware.display.DisplayManager
import android.os.Build
import android.os.SystemClock
import android.view.Display
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.screenshare.DisplayEventMonitor
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.core.nativeplatform.views.screen.DisplayHistory
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import org.junit.Assert.*
import org.junit.Test

class DisplayEventMonitorTest {
    private val runner = InstrumentationRegistry.getInstrumentation()
    private val app = runner.targetContext.applicationContext as DetectAnyApp
    private val collector = ScreenShareCollector(app)
    private val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, app.applicationInfo.targetSdkVersion, null, null)

    private fun read(): Map<String, String> = collector.collect(input).meta
    private fun state() = read()["screen.displayEvents"]

    private fun awaitCount(name: String, expected: Int) {
        val until = SystemClock.elapsedRealtime() + 3_000
        do {
            if (read()[name] == expected.toString()) return
            SystemClock.sleep(50)
        } while (SystemClock.elapsedRealtime() < until)
        assertEquals(name, expected.toString(), read()[name])
    }

    // Only our own SDK object is inspected, to model an already queued callback after teardown.
    private fun currentListener(): DisplayManager.DisplayListener {
        val owner = DisplayHistory::class.java.getDeclaredField("owner")
            .apply { isAccessible = true }.get(null)
        return owner.javaClass.getDeclaredField("registration")
            .apply { isAccessible = true }.get(owner) as DisplayManager.DisplayListener
    }

    @Test fun applicationOwnsRegistrationThroughRecreation() {
        assertEquals("WAITING", state())
        ActivityScenario.launch(MainActivity::class.java).use { page ->
            assertEquals("ACTIVE", state())
            lateinit var previous: DisplayManager.DisplayListener
            page.onActivity {
                previous = currentListener()
                previous.onDisplayChanged(Display.DEFAULT_DISPLAY)
                previous.onDisplayAdded(-1)
                val extra = DisplayEventMonitor.install(app)
                extra.close()
                extra.close()
                assertSame(previous, currentListener())
            }
            awaitCount("screen.displayChanged", 0)
            awaitCount("screen.displayAdded", 0)
            val manager = requireNotNull(app.getSystemService(DisplayManager::class.java))
            // Private logical display with no surface, mirroring or external input.
            val display = requireNotNull(manager.createVirtualDisplay(
                "local-sdk-test", 96, 96, 160, null, DisplayManager.VIRTUAL_DISPLAY_FLAG_OWN_CONTENT_ONLY,
            ))
            try {
                awaitCount("screen.displayAdded", 1)
                page.recreate()
                page.onActivity { assertSame(previous, currentListener()) }
                awaitCount("screen.displayAdded", 1)
            } finally {
                display.release()
            }
            awaitCount("screen.displayRemoved", 1)
            page.moveToState(Lifecycle.State.CREATED)
            assertEquals("WAITING", state())
            assertFalse(read().containsKey("screen.displayRemoved"))
            page.moveToState(Lifecycle.State.RESUMED)
            page.onActivity {
                assertNotSame(previous, currentListener())
                previous.onDisplayRemoved(1)
            }
            awaitCount("screen.displayRemoved", 0)
        }
        assertEquals("WAITING", state())
    }

    @Test fun lateInstallWaitsForNextStartAndOldHandlesAreInert() {
        ActivityScenario.launch(MainActivity::class.java).use { page ->
            val first = app.displayEvents
            try {
                page.onActivity { first.close() }
                assertNull(state())
                page.onActivity {
                    app.displayEvents = DisplayEventMonitor.install(app)
                    first.close()
                }
                assertEquals("WAITING", state())
                page.moveToState(Lifecycle.State.CREATED)
                page.moveToState(Lifecycle.State.RESUMED)
                assertEquals("ACTIVE", state())
            } finally {
                runner.runOnMainSync {
                    app.displayEvents.close()
                    app.displayEvents = DisplayEventMonitor.install(app)
                }
            }
        }
    }
}
