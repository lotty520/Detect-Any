package com.detectany.app

import com.detectany.app.ui.CollectionReceipt
import com.detectany.app.ui.LocalScanner
import com.detectany.app.ui.ScanController
import com.detectany.core.model.ScanTier
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class CollectionRouteTest {
    private val local = LocalScanner({ error("Unexpected local scan") }, { error("Unexpected DB") }, { it })

    @Test fun partialReceiptAndFailureNeverEnterLocalScanOrPublishReport() {
        val caller = Thread.currentThread()
        val receipt = CollectionReceipt(3, 7, 123, 1234)
        var accept = true
        val controller = ScanController(local, mapOf(ScanTier.L2 to {
            check(caller !== Thread.currentThread())
            if (accept) receipt else null
        }))
        assertFalse(controller.collectionOnly(ScanTier.L1))
        assertTrue(controller.collectionOnly(ScanTier.L2))
        assertFalse(controller.collectionOnly(ScanTier.L3))
        for (ok in listOf(true, false, true)) {
            accept = ok
            val finished = CountDownLatch(1)
            controller.runScan(ScanTier.L2) { finished.countDown() }
            assertTrue(finished.await(5, TimeUnit.SECONDS))
            assertEquals(!ok, controller.failed)
            assertEquals(if (ok) receipt else null, controller.receipt)
            assertFalse(controller.scanning)
            assertNull(controller.reports.raw)
            assertNull(controller.reports.model)
            assertNull(controller.reports.comparison)
            assertTrue(controller.reports.history.isEmpty())
        }
    }

    @Test fun snapshotRoutesDoNotChangeAndResultsKeepTheirTier() {
        val quick = CollectionReceipt(3, 4, 235, 1000)
        val full = CollectionReceipt(7, 9, 900, 12000)
        val routes = mutableMapOf<ScanTier, () -> CollectionReceipt?>(
            ScanTier.L1 to { quick }, ScanTier.L2 to { full },
        )
        val controller = ScanController(local, routes)
        routes.clear()
        for (tier in listOf(ScanTier.L1, ScanTier.L2, ScanTier.L1)) {
            val done = CountDownLatch(1)
            controller.runScan(tier) { done.countDown() }
            assertTrue(done.await(5, TimeUnit.SECONDS))
            assertEquals(tier, controller.resultTier)
            assertEquals(if (tier == ScanTier.L1) quick else full, controller.receipt)
            assertFalse(controller.failed)
            assertNull(controller.reports.raw)
            assertTrue(controller.reports.history.isEmpty())
        }
    }

    @Test fun controllerBytecodeDoesNotReferenceEngineOrReportModules() {
        val type = ScanController::class.java
        val bytes = checkNotNull(type.getResourceAsStream("ScanController.class")).use { it.readBytes() }
        val constants = bytes.toString(Charsets.ISO_8859_1)
        for (name in listOf("com/detectany/core/engine/", "com/detectany/feature/report/", "java/io/File")) {
            assertFalse(name, constants.contains(name))
        }
    }

    @Test fun collectionRequiresExplicitWiring() {
        val controller = ScanController(local)
        assertTrue(ScanTier.entries.none(controller::collectionOnly))
    }
}
