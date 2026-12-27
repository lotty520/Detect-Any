package com.detectany.app

import android.os.Build
import android.os.Bundle
import android.os.Debug
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.screenshare.InputEventMonitor
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.core.model.*
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.lang.ref.WeakReference

/** Same standalone C12 benchmark on both APKs. Only aggregate counts leave the device. */
class ScreenLifecycleTest {
    // Inspect our own unminified test build only. No platform fields or release diagnostics.
    @Test fun inputSubscriptionsReleasedAfterRecreation() {
        val runner = InstrumentationRegistry.getInstrumentation()
        val view = InputEventMonitor::class.java.getDeclaredField("view").apply { isAccessible = true }.get(null)
        val pointer = view.javaClass.getDeclaredField("pointer").apply { isAccessible = true }.get(view)
        val observation = pointer.javaClass
        val subscription = observation.getDeclaredField("listener").apply { isAccessible = true }
        val owners = observation.getDeclaredField("owners").apply { isAccessible = true }
        val window = observation.getDeclaredField("window").apply { isAccessible = true }.get(pointer)
        val queue = window.javaClass.getDeclaredField("events").apply { isAccessible = true }
        val listeners = mutableListOf<WeakReference<Any>>()
        fun verifyStopped() {
            runner.runOnMainSync {
                assertNull(subscription.get(pointer))
                assertTrue((owners.get(pointer) as Map<*, *>).isEmpty())
                assertTrue((queue.get(window) as Collection<*>).isEmpty())
            }
        }
        verifyStopped()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            repeat(11) { round ->
                if (round > 0) scenario.recreate()
                scenario.onActivity { page ->
                    assertEquals(setOf(page), (owners.get(pointer) as Map<*, *>).keys)
                    listeners.add(WeakReference(checkNotNull(subscription.get(pointer))))
                }
            }
        }
        verifyStopped()
        runner.waitForIdleSync()
        repeat(3) {
            Runtime.getRuntime().gc()
            System.runFinalization()
            Thread.sleep(120)
        }
        assertEquals(0, listeners.count { it.get() != null })
    }

    @Test fun measure() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("screenTiming") == "1")
        val runner = InstrumentationRegistry.getInstrumentation()
        val app = runner.targetContext
        val collector = ScreenShareCollector(app)
        val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, app.applicationInfo.targetSdkVersion, null, null)
        val pages = mutableListOf<WeakReference<MainActivity>>()
        val micros = mutableListOf<Long>()
        fun settle(): Long {
            runner.waitForIdleSync()
            repeat(3) {
                Runtime.getRuntime().gc()
                System.runFinalization()
                Thread.sleep(120)
            }
            return Debug.getPss()
        }
        val pss = mutableListOf(settle())
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            repeat(2) { collector.collect(input) }
            pss.add(settle())
            repeat(10) { iteration ->
                scenario.onActivity { pages.add(WeakReference(it)) }
                repeat(2) {
                    val start = System.nanoTime()
                    val result = collector.collect(input)
                    micros.add((System.nanoTime() - start) / 1000)
                    assertEquals(CollectorResult.Status.OK, result.status)
                    assertTrue(InputEventMonitor.snapshot().total <= 200)
                }
                scenario.recreate()
                if (iteration == 4 || iteration == 9) pss.add(settle())
            }
        }
        pss.add(settle())
        val retained = pages.count { it.get() != null }
        val sorted = micros.sorted()
        runner.sendStatus(2, Bundle().apply {
            putString("profile", "n=20 medianUs=${(sorted[9]+sorted[10])/2} p95Us=${sorted[18]} maxUs=${sorted.last()} pssKiB=$pss retained=$retained")
        })
        assertTrue(sorted.last() < 10_000_000L)
        assertEquals(0, retained)
        assertEquals(0, InputEventMonitor.snapshot().total)
    }
}
