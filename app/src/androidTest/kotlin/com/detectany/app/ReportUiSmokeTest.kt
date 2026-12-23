package com.detectany.app

import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.os.Process
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.detectany.app.ui.groupByThreat
import com.detectany.app.ui.evidenceGroups
import com.detectany.core.model.ScanTier
import com.detectany.core.model.UserEnvironment
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import org.json.JSONObject
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exercise activity startup and the scan path used by the UI.
 */
@RunWith(AndroidJUnit4::class)
class ReportUiSmokeTest {

    @Test
    fun activityLaunchesAndScreenshotCaptured() {
        // Wake and unlock the device before capture to avoid a black screenshot.
        runCatching {
            val inst0 = InstrumentationRegistry.getInstrumentation()
            val d0 = UiDevice.getInstance(inst0)
            d0.wakeUp()
            Thread.sleep(500)
        }
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        Thread.sleep(1500) // Wait for the first frame.

        val inst = InstrumentationRegistry.getInstrumentation()
        val device = UiDevice.getInstance(inst)
        val out = File(inst.targetContext.externalCacheDir, "walkthrough_l2.png")
        device.takeScreenshot(out)

        assertTrue("No screenshot generated", out.isFile)
        assertTrue("Screenshot too small: ${out.length()}B", out.length() > 20_000)
        scenario.close()
    }

    @Test
    fun automationInstrumentedProbeFiresUnderTestHarness() {
        // This test runs under instrumentation and serves as its own positive control.
        val orchestrator = ScanOrchestrator(InstrumentationRegistry.getInstrumentation().targetContext)
        val report = orchestrator.scan(ScanTier.L2)
        val finding = report.collectorResults.flatMap { it.findings }.firstOrNull { it.ruleId == "automation.instrumented" }
        org.junit.Assert.assertNotNull(
            "Expected automation.instrumented from a thread, argv0 or reflection",
            finding,
        )
        println("INSTR-FINDING observed")
    }

    @Test
    fun diagSolistVsMaps() {
        // Compare loader addresses with mappings to distinguish missing entries from truncated
        // reads.
        val maps = com.detectany.core.nativeplatform.ProcSelfReads.readLines("/proc/self/maps")
        val solist = runCatching { com.detectany.core.nativeplatform.ProbeJni.solist().toList() }.getOrDefault(emptyList())
        println("DIAG maps.lines=${maps.size} solist=${solist.size}")
        var uncovered = 0
        for (line in solist) {
            val name = line.substringBefore('\t')
            val bias = line.substringAfter('\t').toLongOrNull() ?: continue
            if (name == "[anon-linker]") continue
            val ranges = maps.mapNotNull { m ->
                val parts = m.split(Regex("\\s+"))[0].split("-")
                val s = parts.getOrNull(0)?.toLongOrNull(16) ?: return@mapNotNull null
                val e = parts.getOrNull(1)?.toLongOrNull(16) ?: return@mapNotNull null
                s to e
            }
            if (ranges.none { bias >= it.first && bias < it.second }) {
                uncovered++
                if (uncovered <= 5) {
                    println("DIAG-UNCOVERED $name @0x${bias.toString(16)}")
                    maps.filter { it.contains(name.substringAfterLast('/').take(18)) }.take(2).forEach { println("DIAG-MAPS-HIT: $it") }
                }
            }
        }
        println("DIAG uncovered_total=$uncovered")
    }

    @Test
    fun orchestratorFullScanRunsCleanOnEmulator() {
        // Run the same orchestrator as the UI.
        val orchestrator = ScanOrchestrator(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue("Signed builds must load an independent baseline", orchestrator.selfGuardConfigured)
        val report = orchestrator.scan(ScanTier.L2)
        val screen = report.collectorResults.single { it.collector == com.detectany.core.model.CollectorId.C12_SCREEN_SHARE }
        assertTrue("Missing debugging metadata", screen.meta.containsKey("adbEnabled"))
        assertTrue("Debugging alone must not produce a finding", screen.findings.none {
            it.ruleId == "screenshare.adb_enabled" || it.ruleId == "screenshare.adb_session"
        })
        val isEmu = android.os.Build.FINGERPRINT.contains("generic") || android.os.Build.PRODUCT.contains("sdk_gphone")
        if (isEmu) {
            // Emulator indicators are expected on emulator hardware.
            val nonEmulatorFindings = report.collectorResults.flatMap { it.findings }
                .filter { it.category != com.detectany.core.model.Finding.Category.EMULATOR }
                .filter { it.ruleId != "automation.instrumented" } // The test runner itself triggers this finding.
            assertEquals(
                "Unexpected findings outside the emulator category: ${nonEmulatorFindings.size}",
                0, nonEmulatorFindings.size,
            )
        } else {
            // Allow genuine device findings but reject unreadable prologues.
            val prologueMem = report.collectorResults.flatMap { it.findings }
                .filter { it.ruleId.startsWith("integrity.prologue") }
                .map { it.raw["mem"] ?: "" }
            assertTrue("Unexpected textRead artifacts", prologueMem.all { m -> m.any { c -> c != '0' } })
            if (report.verdict.conclusive) {
                assertTrue("The verdict must have grade A evidence", report.verdict.evidenceVector.isNotEmpty())
            }
        }
        assertEquals(ScanOrchestrator.expectedCollectors(ScanTier.L2), report.collectorResults.map { it.collector }.toSet())
        assertEquals(12, report.collectorResults.size)
        assertTrue("L2 exceeded its time budget: ${report.elapsedMs}ms", report.elapsedMs < 10_000) // Allow extra scheduling time on the emulator.
        // Emit a complete, single-line record for the certification scripts.
        val runId = InstrumentationRegistry.getArguments().getString("scanRun") ?: "manual"
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,48}")))
        val coverage = report.coverage
        val rows = coverage.collectors.joinToString(",") { "${it.id.name}:${it.status.name}:${it.reason.name}" }
        val all = report.findings
        // Validate the actual UI and JSON paths without logging private evidence.
        val model = ReportPresenter.present(report)
        val user = requireNotNull(model.userEnvironment)
        val users = requireNotNull(model.userGroup)
        assertEquals(user.visibleInstalls?.toString() ?: "Unknown", users.evidence["Visible app installs including self"])
        assertEquals(user.visibleInstalls, user.installsByType?.values?.sum())
        assertEquals(user.otherInstalls?.toString() ?: "Unknown", users.evidence["Other profiles with this app"])
        assertEquals(user.type == UserEnvironment.Type.CLONE, model.riskTypes.any { it.code == "R303" })
        assertEquals((user.otherInstalls ?: 0) > 0, users.code == "R307")
        assertTrue(model.riskTypes.none { it.code == "R307" })
        val debug = requireNotNull(model.debugEnvironment)
        val evidence = requireNotNull(model.debugGroup).evidence
        assertEquals(8, evidence.size)
        assertEquals(debug.powerSource.name, evidence["Power source"])
        assertEquals("Unknown", evidence["Current ADB host authorized"])
        assertEquals("Unknown", evidence["ADB connected"])
        assertNull(debug.adbConnected)
        assertNull(debug.adbAuthorized)
        val exportedJson = ReportExporter.export(report)
        assertTrue("Local profile metadata leaked", user.toMeta().keys.none { it in exportedJson })
        assertTrue("Debug environment must stay local", "debugEnvironment" !in exportedJson)
        val document = JSONObject(exportedJson)
        assertEquals(3, document.getInt("schemaVersion"))
        assertEquals(model.summary.score, document.getJSONObject("summary").getInt("score"))
        assertEquals(model.summary.rating.name, document.getJSONObject("summary").getString("rating"))
        assertEquals(model.riskTypes.size, document.getJSONArray("riskTypes").length())
        assertEquals(model.appListEvidence.size, document.getJSONArray("appListEvidence").length())
        assertEquals(all.size, model.evidenceGroups().sumOf { it.findings.size })
        assertEquals(all.size, document.getJSONArray("findings").length())
        val refs = model.riskTypes.flatMap { it.evidenceIndices } + model.appListEvidence
        assertEquals(all.indices.toList(), refs.sorted())
        if (InstrumentationRegistry.getArguments().getString("debugEnvironment") == "1") {
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            val app = instrumentation.targetContext.applicationInfo
            assertEquals(app.uid, Process.myUid())
            assertTrue(Process.myUid() != 0 && Process.myUid() != 2000)
            assertEquals(app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0, debug.appDebuggable)
            fun switch(value: Boolean?) = when (value) {
                true -> "ENABLED"
                false -> "DISABLED"
                null -> "UNKNOWN"
            }
            val snapshot = JSONObject()
                .put("developerModeEnabled", switch(debug.developerModeEnabled))
                .put("usbDebuggingEnabled", switch(debug.usbDebuggingEnabled))
                .put("wirelessDebuggingEnabled", switch(debug.wirelessDebuggingEnabled))
                .put("powerSource", debug.powerSource.name)
                .put("adbConnected", debug.adbConnected ?: "UNKNOWN")
                .put("adbAuthorized", debug.adbAuthorized ?: "UNKNOWN")
                .put("appDebuggable", debug.appDebuggable ?: "UNKNOWN")
                .put("debuggerAttached", debug.debuggerAttached ?: "UNKNOWN")
            instrumentation.sendStatus(2, Bundle().apply { putString("debugEnvironment", snapshot.toString()) })
        }
        // Opt in only for a known fixture. Do not log the exported report or certificate data.
        InstrumentationRegistry.getArguments().getString("expectedModuleEvidence")?.let { expected ->
            val groups = groupByThreat(model.findings)
            val exported = document.getJSONArray("findings")
            val rows = (0 until exported.length()).map { exported.getJSONObject(it) }
            val scoped = rows.filter { it.getJSONObject("raw").has("evidence") && it.getString("collector") == "C2_MOUNT" }
            val keys = expected.split(',').filter { it.isNotEmpty() }
            assertEquals(keys.sorted(), scoped.map { it.getString("framework") }.sorted())
            for (row in scoped) {
                val key = row.getString("framework")
                val group = groups.single { it.key == key }
                val item = group.findings.single { it.ruleId == row.getString("ruleId") }
                assertTrue(key in model.frameworkScores)
                assertEquals("C", row.getString("confidence"))
                assertEquals(item.detail, row.getString("detail"))
                assertEquals(item.raw["evidence"], row.getJSONObject("raw").getString("evidence"))
                assertTrue(item.raw.keys.all { it in setOf("evidence", "mountPoint", "fstype", "pathSignature", "networkContext") })
            }
        }
        // Only fixed public certification IDs retain their original identity.
        val publicPlan = setOf("app.magisk", "app.ksu", "app.ksunext", "app.sukisu", "app.apatch",
            "app.lsposed_manager", "app.lspatch", "app.hma")
        val findings = all.indices.joinToString(";") { index ->
            val it = all[index]
            val id = if (it.collector == com.detectany.core.model.CollectorId.C5_APP_FINGERPRINT &&
                it.ruleId in publicPlan) it.ruleId else model.findings[index].ruleId
            val key = "$id(${it.confidence})"
            if (it.ruleId.startsWith("mem.") || it.ruleId.startsWith("mount.")) {
                val detail = it.detail.take(90).map { c -> if (c in "[];\r\n") ' ' else c }.joinToString("")
                "$key[$detail]"
            } else key
        }
        println("SCAN-REPORT v=2 run=$runId tier=${report.tier} state=${coverage.state} valid=${coverage.planValid} " +
            "rows=$rows score=${report.verdict.riskScore} conclusive=${report.verdict.conclusive} " +
            "findings=${all.size} $findings END=$runId")
        val diagnostic = InstrumentationRegistry.getArguments().getString("apatchDiagnostic") == "1"
        apatchDiagnostic(diagnostic, runId, report.collectorResults)?.let { println(it) }
    }
}
