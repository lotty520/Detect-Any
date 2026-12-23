package com.detectany.app

import android.content.Intent
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.virtualenv.RuntimeIdentityMonitor
import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.collectors.virtualenv.VirtualEnvCollector
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.identity.ReplayFixture
import com.detectany.identity.review
import org.junit.Assert.*
import org.junit.Test

class RuntimeIdentityDeviceTest {
    @Test fun replay() {
        assertEquals(ReplayFixture.expected, ReplayFixture.replay())
    }

    @Test fun codeSourceScopeAndRelease() {
        val runner = InstrumentationRegistry.getInstrumentation()
        val app = runner.targetContext.applicationContext as DetectAnyApp
        val input = ScanInput(ScanTier.L2, android.os.Build.VERSION.SDK_INT, 35, null, null)
        val collector = MemoryMapCollector(
            installation = { app.applicationInfo.let { it.sourceDir to it.splitSourceDirs } },
            mapsReader = { listOf("1000-2000 r-xp 00000000 00:00 0 /fixture/MarkerModuleQ73.so") },
            smapsReader = { emptyList() }, fdNames = { emptyList() },
            solist = { listOf("/fixture/MarkerModuleQ73.so\t4096") }, rwxProbe = { 1 },
        )
        runner.runOnMainSync { IdentityDebug.stop() }
        val before = collector.collect(input)
        assertFalse(before.meta.keys.any { it.startsWith("cs.") })
        lateinit var handle: AutoCloseable
        runner.runOnMainSync { handle = RuntimeIdentityMonitor.install(app) }
        try {
            val active = collector.collect(input)
            assertEquals("NO_ENGINE_OBSERVED", active.meta["cs.signal"])
            assertFalse(active.meta.toString().contains("MarkerModuleQ73"))
            assertEquals(before.findings, active.findings)
            assertEquals(before.status, active.status)
            assertFalse(collector.collect(input.copy(tier = ScanTier.L1)).meta.keys.any { it.startsWith("cs.") })
        } finally {
            runner.runOnMainSync { handle.close() }
            assertEquals(before, collector.collect(input))
            runner.runOnMainSync { IdentityDebug.install(app) }
        }
    }

    @Test fun foregroundAndClose() {
        val runner = InstrumentationRegistry.getInstrumentation()
        val app = runner.targetContext.applicationContext as DetectAnyApp
        val collector = VirtualEnvCollector(app)
        fun scan(tier: ScanTier = ScanTier.L2) = collector.collect(ScanInput(tier,
            android.os.Build.VERSION.SDK_INT, 35, null, null)).meta
        fun off() = assertFalse(scan().keys.any { it.startsWith("ri.") })
        runner.runOnMainSync { IdentityDebug.stop() }
        off()
        val activity = runner.startActivitySync(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        lateinit var first: AutoCloseable
        lateinit var second: AutoCloseable
        try {
            runner.runOnMainSync {
                first = RuntimeIdentityMonitor.install(app)
                second = RuntimeIdentityMonitor.install(app)
                first.close()
                first.close()
            }
            assertFalse(scan(ScanTier.L1).keys.any { it.startsWith("ri.") })
            repeat(2) { scan() }
            assertEquals("NO_PAGE", scan()["ri.root.PAGE_CLASS"])
            runner.runOnMainSync { activity.recreate() }
            runner.waitForIdleSync()
            val samples = List(5) { scan() }
            runner.sendStatus(2, Bundle().apply {
                putString("identity", samples.joinToString(",") { it["ri.failure"] ?: it["ri.summary"] ?: "NONE" })
            })
            val last = samples.last()
            assertTrue(last.containsKey("av.state"))
            assertEquals("VALUE", last["ri.root.PAGE_CLASS"])
            assertNotNull(review(last, 2))
            assertNotNull(review(scan(ScanTier.L3), 3))
        } finally {
            runner.runOnMainSync { second.close(); activity.finish() }
            off()
            runner.runOnMainSync { IdentityDebug.install(app) }
        }
    }
}
