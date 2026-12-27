package com.detectany.app

import android.os.Bundle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.detectany.app.ui.CollectionReceipt
import com.detectany.app.ui.LocalScanner
import com.detectany.app.ui.ScanController
import com.detectany.core.model.ScanTier
import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Limits
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class AppSdkRouteTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val app = inst.targetContext.applicationContext as DetectAnyApp

    private fun ScanController.awaitScan(tier: ScanTier) {
        val done = CountDownLatch(1)
        runScan(tier) { done.countDown() }
        assertTrue(done.await(15, TimeUnit.SECONDS))
    }

    private fun ScanController.assertNoReport() {
        assertNull(reports.raw)
        assertNull(reports.model)
        assertNull(reports.comparison)
        assertFalse(hasFindings)
        assertEquals(app.getString(R.string.empty_export), exportReport(app))
    }

    @Test fun launchButtonCollectsAndRecreationKeepsOnlyMetadata() {
        val controller = checkNotNull(app.collectionController)
        val device = UiDevice.getInstance(inst)
        val prior = controller.reports.history
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { assertSame(controller, (it.application as DetectAnyApp).collectionController) }
            fun scan(tier: ScanTier, planned: Int): CollectionReceipt {
                val priorTier = controller.resultTier
                checkNotNull(device.wait(Until.findObject(By.res("tier_${tier.name}")), 8_000)).click()
                assertEquals(priorTier, controller.resultTier)
                checkNotNull(device.wait(Until.findObject(By.res("start_scan")), 8_000)).click()
                assertTrue(device.wait(Until.hasObject(By.res("collection_stats_${tier.name}")), 16_000))
                assertFalse(device.hasObject(By.res("scan_summary")))
                val result = checkNotNull(controller.receipt)
                assertEquals(tier, controller.resultTier)
                assertEquals(planned, result.planned)
                assertTrue(result.payloads in 1..planned)
                if (tier == ScanTier.L2) assertEquals(planned, result.payloads)
                assertTrue(result.bytes in 1..Limits.PILOT.frame)
                assertTrue(result.collectUs in 1L..10_000_000L)
                controller.assertNoReport()
                assertEquals(prior, controller.reports.history)
                inst.sendStatus(0, Bundle().apply {
                    putString("appCollection", "tier=$tier payloads=${result.payloads}/${result.planned} " +
                        "bytes=${result.bytes} collectUs=${result.collectUs}")
                })
                return result
            }
            scan(ScanTier.L1, AndroidQuickV1.ITEMS.size)
            scan(ScanTier.L2, AndroidFullV1.ITEMS.size)
            val quick = scan(ScanTier.L1, AndroidQuickV1.ITEMS.size)
            scenario.recreate()
            assertTrue(device.wait(Until.hasObject(By.res("collection_stats_L1")), 8_000))
            assertSame(quick, controller.receipt)
            assertFalse(controller.failed)
            device.findObject(By.res("tab_settings")).click()
            val export = checkNotNull(device.wait(Until.findObject(By.res("export_report")), 5_000))
            assertFalse(export.isEnabled)
        }
    }

    @Test fun inFlightCollectionIsExclusiveAndBreaksComparison() {
        val calls = AtomicInteger()
        val local = mutableListOf<ScanTier>()
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val done = CountDownLatch(1)
        val fixture = ScanCoverageDeviceTest()
        val receipt = CollectionReceipt(2, 3, 256, 3_500)
        val scanner = LocalScanner({ tier ->
            local.add(tier)
            fixture.replay(tier = tier)
        }, { 26 }, { it })
        val gated: () -> CollectionReceipt? = {
            when (calls.incrementAndGet()) {
                1 -> {
                    entered.countDown()
                    check(resume.await(10, TimeUnit.SECONDS))
                    receipt
                }
                2 -> null
                3 -> throw SecurityException()
                else -> receipt
            }
        }
        val controller = ScanController(scanner, mapOf(ScanTier.L1 to gated, ScanTier.L2 to gated))
        controller.awaitScan(ScanTier.L3)
        assertNotNull(controller.reports.raw)
        val history = controller.reports.history
        controller.runScan(ScanTier.L2) { done.countDown() }
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertTrue(controller.scanning)
            controller.assertNoReport()
            controller.runScan(ScanTier.L1)
            controller.runScan(ScanTier.L2)
            controller.runScan(ScanTier.L3)
        } finally {
            resume.countDown()
        }
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals(1, calls.get())
        assertEquals(receipt, controller.receipt)
        controller.assertNoReport()
        for (tier in listOf(ScanTier.L1, ScanTier.L2)) {
            controller.awaitScan(tier)
            assertTrue(controller.failed)
            assertNull(controller.receipt)
            controller.assertNoReport()
        }
        controller.awaitScan(ScanTier.L1)
        assertFalse(controller.failed)
        assertEquals(receipt, controller.receipt)
        assertEquals(history, controller.reports.history)
        controller.awaitScan(ScanTier.L3)
        assertEquals(listOf(ScanTier.L3, ScanTier.L3), local)
        assertEquals(ScanTier.L3, controller.reports.raw?.tier)
        assertNull(controller.receipt)
        assertNull(controller.reports.comparison)
        assertEquals(listOf("L3", "L3"), controller.reports.history.map { it.tier })
        repeat(4) { controller.awaitScan(ScanTier.L3) }
        assertEquals(5, controller.reports.history.size)
        assertNotNull(controller.reports.comparison)
    }
}
