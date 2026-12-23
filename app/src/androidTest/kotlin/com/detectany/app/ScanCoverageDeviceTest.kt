package com.detectany.app

import android.os.Bundle

import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.ui.Modifier
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.detectany.app.ui.*
import com.detectany.app.ui.theme.DetectAnyTheme
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.CollectorResult.Status
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ScanComparison
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class ScanCoverageDeviceTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(inst)

    private fun replay(
        blocked: Set<CollectorId> = emptySet(),
        timeout: Set<CollectorId> = emptySet(),
        limited: Boolean = false,
        hit: CollectorId? = null,
        paths: PathCoverage? = null,
        tier: ScanTier = ScanTier.L2,
        recording: String? = null,
    ): DetectionEngine.ScanReport {
        val probes = ScanOrchestrator.expectedCollectors(tier).map { key ->
            object : Collector {
                override val id = key
                override fun collect(input: ScanInput): CollectorResult {
                    if (id in timeout) CountDownLatch(1).await(5, TimeUnit.SECONDS)
                    if (id == C1_PATH && paths != null) return CollectorResult(id, paths.status, meta = paths.toMeta())
                    val status = when {
                        id in blocked -> Status.BLOCKED
                        limited && id == C4_ENDPOINT -> Status.DEGRADED
                        else -> Status.OK
                    }
                    val findings = if (id == hit) listOf(
                        Finding("test.strong", id, Confidence.A, Finding.Category.INSTRUMENTATION, "frida", "test", emptyMap()),
                    ) else emptyList()
                    val meta = if (id == C12_SCREEN_SHARE && recording != null)
                        mapOf("screen.recording" to recording) else mapOf("unixGate" to "BLOCKED")
                    return CollectorResult(id, status, findings, meta)
                }
            }
        }
        val engine = DetectionEngine(
            probes, RulesEngine(BundledRuleSet.ruleSet),
            executorFactory = { java.util.concurrent.Executors.newFixedThreadPool(4) },
            collectorTimeoutMs = 800,
        )
        return try {
            engine.scan(ScanInput(tier, 35, 35, null, null))
        } finally {
            engine.shutdown()
        }
    }

    private fun ScanController.runAndWait(tier: ScanTier = ScanTier.L2) {
        val done = CountDownLatch(1)
        runScan(tier) { done.countDown() }
        assertTrue(done.await(10, TimeUnit.SECONDS))
    }

    @Test fun failedScanBreaksComparisonAndDisablesExport() {
        val report = replay()
        val resume = CountDownLatch(1)
        val calls = java.util.concurrent.atomic.AtomicInteger()
        val controller = ScanController({
            if (calls.incrementAndGet() == 2) {
                resume.await(10, TimeUnit.SECONDS)
                error("test scan failure")
            }
            report
        }, { 19 }, { it })
        assertNull(controller.rawReport)
        controller.runAndWait()
        assertNull(controller.lastDelta)
        val done = CountDownLatch(1)
        controller.runScan(ScanTier.L2) { done.countDown() }
        controller.runScan(ScanTier.L2)
        assertTrue(controller.scanning)
        assertNull(controller.reportModel)
        assertTrue(controller.exportReport(inst.targetContext).startsWith("No report"))
        resume.countDown()
        assertTrue(done.await(10, TimeUnit.SECONDS))
        assertTrue(controller.failed)
        assertNull(controller.rawReport)
        assertEquals(2, calls.get())
        assertEquals(1, controller.scanHistory.size)
        controller.runAndWait()
        assertNull(controller.lastDelta)
        assertFalse(controller.failed)
        controller.runAndWait()
        assertTrue(controller.lastDelta is ScanComparison.Delta)
        assertEquals(3, controller.scanHistory.size)
    }

    private fun visible(text: String) {
        // The Compose accessibility tree can change during the final selector poll.
        if (!device.wait(Until.hasObject(By.textContains(text)), 8000)) {
            inst.waitForIdleSync()
            assertTrue("Missing: $text", device.findObjects(By.textContains("")).any { it.text?.contains(text) == true })
        }
        device.waitForIdle(1200)
    }

    private fun toggleFilesystem() {
        // A completed scan can still have a pending Compose list update.
        val card = checkNotNull(device.wait(Until.findObject(By.text("Filesystem & Mounts")), 8000)) {
            "Filesystem & Mounts did not appear after the scan"
        }
        card.click()
    }

    private fun expandObservations() {
        val title = "Screen and input observations"
        visible(title)
        val root = checkNotNull(inst.uiAutomation.rootInActiveWindow)
        fun headerLabel(node: android.view.accessibility.AccessibilityNodeInfo): android.view.accessibility.AccessibilityNodeInfo? {
            if (node.text?.contains(title) == true && node.packageName?.toString() == inst.targetContext.packageName) return node
            return (0 until node.childCount).firstNotNullOfOrNull { node.getChild(it)?.let(::headerLabel) }
        }
        val label = checkNotNull(headerLabel(root))
        val header = generateSequence(label) { it.parent }.first { it.isClickable }
        assertTrue(header.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK))
        visible("Recording visibility")
    }

    @Test fun screenCoverageIsLocalAndUnscored() {
        device.wakeUp()
        val report = replay(recording = "NOT_VISIBLE")
        val controller = ScanController({ if (it == ScanTier.L2) report else replay(tier = it) }, { 19 }, { it })
        controller.runAndWait()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var page by androidx.compose.runtime.mutableIntStateOf(0)
            scenario.onActivity { activity ->
                activity.setContent {
                    DetectAnyTheme {
                        Box(Modifier.systemBarsPadding()) {
                            if (page == 0) ScanScreen(controller, {}, { page = 1 })
                            else ModulesScreen(controller)
                        }
                    }
                }
            }
            visible("Some screen or input checks were limited")
            device.findObject(By.text("Browse capabilities")).click()
            expandObservations()
            visible("Other mirroring methods")
            assertEquals(0, controller.reportModel?.riskScore)
            assertFalse(ReportExporter.export(report).contains("screen."))
            controller.runAndWait(ScanTier.L1)
            visible("2 collectors")
            expandObservations()
            visible("Not run")
            assertFalse(device.hasObject(By.textContains("Other mirroring methods")))
            assertTrue(requireNotNull(controller.reportModel?.screenCoverage).group.evidence.values.all { it == "Not run" })
        }
    }

    @Test fun coverageAcrossPagesAndRecovery() {
        device.wakeUp()
        var report = replay()
        val controller = ScanController({ report }, { 19 }, { it })
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            var page by androidx.compose.runtime.mutableIntStateOf(0)
            controller.runAndWait()
            scenario.onActivity { activity ->
                activity.setContent {
                    DetectAnyTheme {
                        Box(Modifier.systemBarsPadding()) {
                            when (page) {
                                0 -> ScanScreen(controller, {}, { page = 2 })
                                1 -> EvidenceScreen(controller)
                                else -> ModulesScreen(controller)
                            }
                        }
                    }
                }
            }
            visible("No findings in this scan")
            report = replay(limited = true)
            controller.runAndWait()
            visible("Some checks were limited")
            device.findObject(By.text("Browse capabilities")).click()
            visible("12 collectors")
            report = replay(paths = PathCoverage(0, 17, 16, 0))
            controller.runAndWait()
            toggleFilesystem()
            visible("Paths resolved 17/33")
            visible("Inaccessible 16")
            toggleFilesystem()
            report = replay(setOf(C2_MOUNT), hit = C7_CODE_INTEGRITY)
            controller.runAndWait()
            visible("11 OK")
            visible("Blocked")
            toggleFilesystem()
            visible("Mounts, Device IDs & System CAs")
            assertTrue(device.findObjects(By.text("Blocked")).size >= 2)
            page = 1
            visible("Findings shown are partial")
            device.findObject(By.textContains("WEAK 0")).click()
            visible("No findings match this filter")
            page = 0
            visible("Detected · conclusive evidence")
            report = replay(hit = C9_INSTRUMENTATION)
            controller.runAndWait()
            visible("All scheduled checks completed")
            report = replay(timeout = setOf(C6_MEMORY_MAP, C7_CODE_INTEGRITY, C9_INSTRUMENTATION), limited = true)
            assertEquals(3, report.coverage.collectors.count { it.reason == ScanCoverage.Reason.TIMEOUT })
            controller.runAndWait()
            visible("Risks cannot be ruled out")
            visible("Cannot compare results")
            assertFalse(device.hasObject(By.textContains("Not detected this time")))
            assertTrue(controller.lastDelta is ScanComparison.Unavailable)
            val json = JSONObject(ReportExporter.export(controller.rawReport!!))
            val summary = json.getJSONObject("coverage")
            assertEquals("INCOMPLETE", summary.getString("state"))
            val rows = summary.getJSONArray("collectors")
            assertEquals(3, (0 until rows.length()).count { rows.getJSONObject(it).getString("reason") == "TIMEOUT" })
            page = 1
            visible("Risks cannot be ruled out")
            page = 2
            visible("3 unfinished")
            page = 0
            visible("Start Scan")
            report = replay(hit = C9_INSTRUMENTATION)
            device.findObject(By.text("Start Scan")).click()
            visible("All scheduled checks completed")
            assertTrue(controller.lastDelta is ScanComparison.Unavailable)
            controller.runAndWait()
            assertTrue(controller.lastDelta is ScanComparison.Delta)
        } finally {
            scenario.close()
        }
    }

    @Test fun realTierPlans() {
        val app = ScanOrchestrator(inst.targetContext)
        for (tier in ScanTier.entries) {
            val report = app.scan(tier)
            val coverage = report.coverage
            assertEquals(ScanOrchestrator.expectedCollectors(tier), coverage.collectors.map { it.id }.toSet())
            assertTrue(coverage.planValid)
            assertTrue(coverage.collectors.none { it.status == ScanCoverage.Status.MISSING || it.status == ScanCoverage.Status.INVALID })
            val exported = JSONObject(ReportExporter.export(report)).getJSONObject("coverage")
            assertEquals(coverage.state.name, exported.getString("state"))
            assertEquals(coverage.collectors.size, exported.getJSONArray("collectors").length())
            val row = coverage.collectors.single { it.id == C1_PATH }
            val paths = requireNotNull(row.paths)
            val json = exported.getJSONArray("collectors").getJSONObject(coverage.collectors.indexOf(row))
            assertEquals(row.reason.name, json.getString("reason"))
            assertEquals(paths.probed, json.getJSONObject("paths").getInt("probed"))
            assertEquals(paths.resolved, json.getJSONObject("paths").getInt("resolved"))
            assertEquals(paths.inaccessible, json.getJSONObject("paths").getInt("inaccessible"))
            assertEquals(0, paths.failed)
            inst.sendStatus(2, Bundle().apply {
                putString("pathCoverage", "$tier ${row.status} ${row.reason} ${paths.resolved}/${paths.probed} $paths")
            })
            val limited = coverage.collectors.filter { it.status != ScanCoverage.Status.OK }
            println("TIER-CHECK $tier ${report.elapsedMs}ms ${coverage.state} $limited")
        }
    }
}
