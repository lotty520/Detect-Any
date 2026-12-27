package com.detectany.app

import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle

import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.widthIn
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.ui.Modifier
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.detectany.app.ui.*
import com.detectany.app.ui.theme.DetectAnyTheme
import com.detectany.collectors.screenshare.InputEventMonitor
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.CollectorResult.Status
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ScanComparison
import com.detectany.feature.report.ScreenCoverage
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

    internal fun replay(
        blocked: Set<CollectorId> = emptySet(),
        timeout: Set<CollectorId> = emptySet(),
        limited: Boolean = false,
        hit: CollectorId? = null,
        paths: PathCoverage? = null,
        tier: ScanTier = ScanTier.L2,
        recording: String? = null,
        extra: List<Finding> = emptyList(),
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
                    return CollectorResult(id, status, findings + extra.filter { it.collector == id }, meta)
                }
            }
        }
        val engine = DetectionEngine(
            probes, RulesEngine(BundledRuleSet.ruleSet),
            executorFactory = { java.util.concurrent.Executors.newFixedThreadPool(4) },
            collectorTimeoutMs = 800,
        )
        return try {
            engine.scan(ScanInput(tier, 35, 35, null, null), tier)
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
        val controller = ScanController(LocalScanner({
            if (calls.incrementAndGet() == 2) {
                resume.await(10, TimeUnit.SECONDS)
                error("test scan failure")
            }
            report
        }, { 19 }, { it }))
        assertNull(controller.reports.raw)
        controller.runAndWait()
        assertNull(controller.reports.comparison)
        val done = CountDownLatch(1)
        controller.runScan(ScanTier.L2) { done.countDown() }
        controller.runScan(ScanTier.L2)
        assertTrue(controller.scanning)
        assertNull(controller.reports.model)
        assertEquals(inst.targetContext.getString(R.string.empty_export), controller.exportReport(inst.targetContext))
        resume.countDown()
        assertTrue(done.await(10, TimeUnit.SECONDS))
        assertTrue(controller.failed)
        assertNull(controller.reports.raw)
        assertEquals(2, calls.get())
        assertEquals(1, controller.reports.history.size)
        controller.runAndWait()
        assertNull(controller.reports.comparison)
        assertFalse(controller.failed)
        controller.runAndWait()
        assertTrue(controller.reports.comparison is ScanComparison.Delta)
        assertEquals(3, controller.reports.history.size)
    }

    private fun visible(text: String) {
        // The Compose accessibility tree can change during the final selector poll.
        if (!device.wait(Until.hasObject(By.textContains(text)), 8000)) {
            inst.waitForIdleSync()
            assertTrue("Missing: $text", device.findObjects(By.textContains("")).any { it.text?.contains(text) == true })
        }
        device.waitForIdle(1200)
    }

    private fun tapLabel(text: String) {
        val target = checkNotNull(device.wait(Until.findObject(By.text(text)), 6000)) { "Missing button: $text" }
        target.click()
        device.waitForIdle(1200)
    }

    private fun toggleFilesystem() {
        // A new report replaces the keyed Compose list. Wait for it to settle and
        // resolve the label again instead of clicking a node from the previous list.
        visible("Filesystem & Mounts")
        tapLabel("Filesystem & Mounts")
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

    @Test fun screenServiceFailuresReachCoverageAndRecover() {
        var denyInput = true
        val probe = ScreenShareCollector(object : ContextWrapper(inst.targetContext) {
            override fun getApplicationContext() = this
            override fun getSystemService(name: String): Any? = when (name) {
                Context.MEDIA_ROUTER_SERVICE -> throw SecurityException("private")
                Context.DISPLAY_SERVICE -> null
                Context.INPUT_SERVICE -> if (denyInput) null else super.getSystemService(name)
                else -> super.getSystemService(name)
            }
        })
        // Replay the API 34 gates so recording and /proc/net/unix cannot provide a reading.
        val input = ScanInput(ScanTier.L2, 34, 35, null, null)
        val engine = DetectionEngine(listOf(probe), RulesEngine(BundledRuleSet.ruleSet))
        InputEventMonitor.reset()
        try {
            val failed = engine.scan(input)
            val result = failed.collectorResults.single()
            assertEquals(Status.BLOCKED, result.status)
            assertEquals("UNSUPPORTED", result.meta["screen.recording"])
            for (key in listOf("route", "display", "input", "pointer", "endpoint")) {
                assertEquals(key, "UNAVAILABLE", result.meta["screen.$key"])
            }
            assertNull(result.meta["screen.endpoints"])
            assertNull(result.meta["screen.displays"])
            assertTrue(failed.findings.isEmpty())
            assertEquals(ScanCoverage.State.INCOMPLETE, failed.coverage.state)
            assertEquals(ScanCoverage.Reason.BLOCKED, failed.coverage.collectors.single().reason)
            assertEquals(setOf("Blocked"), ScreenCoverage.from(failed).group.evidence.values.toSet())

            denyInput = false
            val recovered = engine.scan(input)
            assertEquals(ScanCoverage.State.COMPLETE, recovered.coverage.state)
            assertTrue(recovered.collectorResults.single().meta["screen.input"] in setOf("NONE", "PRESENT"))
            val screen = ScreenCoverage.from(recovered)
            assertTrue(screen.limited)
            assertEquals("Unavailable", screen.group.evidence["Secondary displays"])
            assertEquals(0, recovered.verdict.riskScore)
        } finally {
            engine.shutdown()
        }
    }

    @Test fun timedOutScreenCollectorCannotPublishRecordingState() {
        val report = replay(timeout = setOf(C12_SCREEN_SHARE), recording = "VISIBLE")
        assertEquals(ScanCoverage.State.INCOMPLETE, report.coverage.state)
        assertEquals(ScanCoverage.Reason.TIMEOUT, report.coverage.collectors.single { it.id == C12_SCREEN_SHARE }.reason)
        val screen = ScreenCoverage.from(report)
        assertEquals(setOf("Blocked"), screen.group.evidence.values.toSet())
        assertNull(screen.recordingNote)
    }

    @Test fun screenCoverageIsLocalAndUnscored() {
        device.wakeUp()
        val report = replay(recording = "NOT_VISIBLE")
        val controller = ScanController(LocalScanner({ if (it == ScanTier.L2) report else replay(tier = it) }, { 19 }, { it }))
        controller.runAndWait()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var page by androidx.compose.runtime.mutableIntStateOf(0)
            scenario.onActivity { activity ->
                activity.setContent {
                    WithLanguage(AppLanguage.ENGLISH) {
                        DetectAnyTheme {
                            Box(Modifier.systemBarsPadding()) {
                                if (page == 0) ScanScreen(controller, {}, { page = 1 })
                                else ModulesScreen(controller)
                            }
                        }
                    }
                }
            }
            visible("Some screen or input checks were limited")
            device.findObject(By.text("Browse capabilities")).click()
            expandObservations()
            visible("Other mirroring methods")
            assertEquals(0, controller.reports.model?.riskScore)
            assertFalse(ReportExporter.export(report).contains("screen."))
            controller.runAndWait(ScanTier.L1)
            visible("L1 · Total")
            visible("2 collectors")
            expandObservations()
            visible("Not run")
            assertFalse(device.hasObject(By.textContains("Other mirroring methods")))
            assertTrue(requireNotNull(controller.reports.model?.screenCoverage).group.evidence.values.all { it == "Not run" })
        }
    }

    @Test fun coverageAcrossPagesAndRecovery() {
        device.wakeUp()
        var report = replay()
        val controller = ScanController(LocalScanner({ report }, { 19 }, { it }))
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            var page by androidx.compose.runtime.mutableIntStateOf(0)
            controller.runAndWait()
            scenario.onActivity { activity ->
                activity.setContent {
                    WithLanguage(AppLanguage.ENGLISH) {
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
            tapLabel("Filter")
            tapLabel("Weak 0")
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
            assertTrue(controller.reports.comparison is ScanComparison.Unavailable)
            val json = JSONObject(ReportExporter.export(controller.reports.raw!!))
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
            assertTrue(controller.reports.comparison is ScanComparison.Unavailable)
            controller.runAndWait()
            assertTrue(controller.reports.comparison is ScanComparison.Delta)
        } finally {
            scenario.close()
        }
    }

    // UI-FR-002: a focused risk opens its direct evidence on the Threats tab.
    @Test fun reportLinksKeepThreatsSelectedAndFiltersCanBeCleared() {
        device.wakeUp()
        val controller = ScanController(LocalScanner({ replay(hit = C9_INSTRUMENTATION, tier = it) }, { 19 }, { it }))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setContent { DetectAnyTheme(darkTheme = false) { AppShell(controller, AppLanguage.ENGLISH) } }
            }
            visible("L2 Full")
            device.findObject(By.text("Start Scan")).click()
            val english = android.content.res.Configuration(inst.targetContext.resources.configuration)
            english.setLocale(java.util.Locale.ENGLISH)
            val risk = inst.targetContext.createConfigurationContext(english).getString(R.string.risk_r203)
            visible(risk)
            visible("View 1 finding")
            assertTrue(device.hasObject(By.res("start_scan")))
            assertEquals("L2", controller.reports.model?.tier)
            tapLabel(risk)
            visible("strong")
            assertFalse(device.hasObject(By.text("test.strong")))
            tapLabel("strong")
            visible("test.strong")
            device.pressBack()
            visible("1 risk type · 1 finding")
            assertTrue(device.findObjects(By.text("Threats")).size >= 2)
            tapLabel("Filter")
            tapLabel("Weak 0")
            visible("No findings match")
            tapLabel("Clear filter")
            visible("strong")
            device.findObject(By.text("Capabilities")).click()
            visible("12 collectors")
            device.findObject(By.text("Settings")).click()
            visible("Redacted JSON")
        }
    }

    // UI-FR-001/003 and UI-NFR-001: scoped overrides leave system settings untouched.
    @Test fun narrowDarkShellCanBrowseChecksBeforeScanning() {
        device.wakeUp()
        val controller = ScanController(LocalScanner({ replay(tier = it) }, { 19 }, { it }))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setContent {
                    val scale = androidx.compose.ui.platform.LocalDensity.current.density
                    androidx.compose.runtime.CompositionLocalProvider(
                        androidx.compose.ui.platform.LocalDensity provides androidx.compose.ui.unit.Density(scale, 1.3f)
                    ) {
                        Box(Modifier.widthIn(max = 320.dp)) {
                            DetectAnyTheme(darkTheme = true) { AppShell(controller, AppLanguage.ENGLISH) }
                        }
                    }
                }
            }
            visible("L2 Full")
            device.findObject(By.text("L1 Quick")).click()
            visible("system properties")
            device.findObject(By.text("Capabilities")).click()
            visible("Filesystem & Mounts")
            assertFalse(device.hasObject(By.textContains("12 collectors")))
            device.findObject(By.text("Settings")).click()
            visible("Run a scan to enable JSON export")
            device.findObject(By.text("Scan")).click()
            visible("system properties")
            device.findObject(By.text("Start Scan")).click()
            visible("No findings in this scan")
            assertEquals("L1", controller.reports.model?.tier)
            device.findObject(By.text("L1 Quick")).click()
            visible("L3 Deep")
            device.findObject(By.text("L3 Deep")).click()
            visible("L3 Deep")
            assertEquals("L1", controller.reports.model?.tier)
            val elapsed = requireNotNull(controller.reports.model).elapsedMs
            visible("Total $elapsed ms")
            assertEquals(1, device.findObjects(By.text("Browse capabilities")).size)
            val summary = device.findObject(By.res("scan_summary")).visibleBounds
            val score = device.findObject(By.text("Risk score")).visibleBounds
            for (label in listOf("Total $elapsed ms", "Browse capabilities")) {
                val bounds = device.findObject(By.text(label)).visibleBounds
                assertTrue(summary.contains(bounds) && score.bottom <= bounds.top)
            }
            assertTrue(summary.contains(score))
            assertTrue(summary.bottom <= device.findObject(By.text("L3 Deep")).visibleBounds.top)
            assertTrue(summary.bottom <= device.findObject(By.res("start_scan")).visibleBounds.top)
            tapLabel("Browse capabilities")
            visible("L1 · Total $elapsed ms")
            visible("2 collectors")
        }
    }

    @Test fun languageChangesKeepTheReportAndOnlyOneExpandedRisk() {
        device.wakeUp()
        val controller = ScanController(LocalScanner({ replay(tier = it, extra = listOf(
            Finding("hosting.droidplugin", C6_MEMORY_MAP, Confidence.C, Finding.Category.VIRTUAL_ENV,
                null, "Synthetic hosting", emptyMap()),
            Finding("network.vpn_active", C11_BEHAVIORAL, Confidence.C, Finding.Category.NETWORK_MITM,
                null, "Synthetic VPN", emptyMap()),
        )) }, { 19 }, { it }))
        controller.runAndWait()
        val original = requireNotNull(controller.reports.model)
        val config = android.content.res.Configuration(inst.targetContext.resources.configuration)
        config.setLocale(java.util.Locale.SIMPLIFIED_CHINESE)
        val cn = inst.targetContext.createConfigurationContext(config)
        fun zh(id: Int) = cn.getString(id)
        assertNotEquals("Settings", zh(R.string.tab_settings))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setContent {
                    var language by remember { mutableStateOf(AppLanguage.ENGLISH) }
                    DetectAnyTheme { AppShell(controller, language) { language = it } }
                }
            }
            tapLabel("Settings")
            tapLabel("Language")
            tapLabel(zh(R.string.language_chinese))
            visible(zh(R.string.settings_language))
            assertTrue(device.hasObject(By.res("export_report")))
            assertTrue(device.hasObject(By.res("tab_settings")))
            assertTrue(device.hasObject(By.res("tab_evidence")))
            tapLabel(zh(R.string.tab_threats))
            visible(zh(R.string.risk_r302))
            tapLabel(zh(R.string.select_grade))
            tapLabel(cn.getString(R.string.filter_weak, 2))
            visible(zh(R.string.grade_weak))
            tapLabel(zh(R.string.risk_r302))
            visible(zh(R.string.obs_hosted))
            tapLabel(zh(R.string.risk_r601))
            visible(zh(R.string.obs_vpn))
            assertFalse(device.hasObject(By.text(zh(R.string.obs_hosted))))
            tapLabel(zh(R.string.obs_vpn))
            visible("network.vpn_active")
            visible(zh(R.string.rule))
            device.pressBack()
            device.waitForIdle(1200)
            tapLabel(zh(R.string.tab_capabilities))
            visible(zh(R.string.obs_screen))
            tapLabel(zh(R.string.tab_scan))
            visible(zh(R.string.risk_score))
            visible(cn.getString(R.string.modules_total_ms, original.elapsedMs))
            assertEquals(1, device.findObjects(By.text(zh(R.string.browse_capabilities))).size)
            tapLabel(zh(R.string.tab_settings))
            tapLabel(zh(R.string.settings_language))
            tapLabel("English")
            visible("Online updates")
            assertSame(original, controller.reports.model)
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
