package com.detectany.app

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.detectany.core.model.ScanTier
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * 任务 7.1/7.2 设备验证：Activity 启动走查 + 截图工件 + UI 所用同一编排器全链路扫描。
 */
@RunWith(AndroidJUnit4::class)
class ReportUiSmokeTest {

    @Test
    fun activityLaunchesAndScreenshotCaptured() {
        // 2026-11-11：华为真机锁屏/暗屏时截图仅 ~7KB（黑屏）——唤醒并解锁后再截
        runCatching {
            val inst0 = InstrumentationRegistry.getInstrumentation()
            val d0 = UiDevice.getInstance(inst0)
            d0.wakeUp()
            Thread.sleep(500)
        }
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        Thread.sleep(1500) // 首帧稳定

        val inst = InstrumentationRegistry.getInstrumentation()
        val device = UiDevice.getInstance(inst)
        val out = File(inst.targetContext.externalCacheDir, "walkthrough_l2.png")
        device.takeScreenshot(out)

        assertTrue("截图工件未生成", out.isFile)
        assertTrue("截图异常小: ${out.length()}B", out.length() > 20_000)
        scenario.close()
    }

    @Test
    fun automationInstrumentedProbeFiresUnderTestHarness() {
        // 构造性真阳性：本测试自身跑在 am instrument 下——automation.instrumented 必须命中。
        // 同时打印实际证据向量（thread/argv0/class），供多环境实证校准。
        val orchestrator = ScanOrchestrator(InstrumentationRegistry.getInstrumentation().targetContext)
        val report = orchestrator.scan(ScanTier.L2)
        val finding = report.collectorResults.flatMap { it.findings }.firstOrNull { it.ruleId == "automation.instrumented" }
        org.junit.Assert.assertNotNull(
            "instrumented 进程内 automation.instrumented 应命中（线程/argv0/反射三证据至少其一）",
            finding,
        )
        println("INSTR-FINDING detail=${finding?.detail} raw=${finding?.raw}")
    }

    @Test
    fun diagSolistVsMaps() {
        // 诊断工具（2026-11-12 mem.hidden_mapping FP 取证）：打印 maps 行数、solist 数、
        // 未覆盖条目明细，以及样本库在 maps 中的原始行——区分「整库缺席/起点错位/读取截断」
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
        // UI 背后的同一编排器（7.2「逐项一致」的数据源）：全链路 L2 扫描可执行、干净环境零误报
        // 2026-11-16 R8 校准：变体分流——debug 走运行时实测分支；release 走装配常量分支（P3 哨兵设计）
        val orchestrator = ScanOrchestrator(InstrumentationRegistry.getInstrumentation().targetContext)
        if (com.detectany.app.BuildConfig.DEBUG) {
            assertTrue("debug 构建应走运行时预期分支(usesNative=${orchestrator.selfGuardUsesNativeExpected})", !orchestrator.selfGuardUsesNativeExpected)
        } else {
            assertTrue("release 构建应走装配常量分支(usesNative=${orchestrator.selfGuardUsesNativeExpected})", orchestrator.selfGuardUsesNativeExpected)
        }
        val report = orchestrator.scan(ScanTier.L2)
        val isEmu = android.os.Build.FINGERPRINT.contains("generic") || android.os.Build.PRODUCT.contains("sdk_gphone")
        if (isEmu) {
            // 模拟器上检测到模拟器信号是真阳性；仅断无非模拟器域命中
            val nonEmulatorFindings = report.collectorResults.flatMap { it.findings }
                .filter { it.category != com.detectany.core.model.Finding.Category.EMULATOR }
                .filter { it.ruleId != "screenshare.adb_enabled" } // 模拟器 ADB 恒开
                .filter { it.ruleId != "automation.instrumented" } // 本测试自身跑在 instrumentation 下——该探针恒真阳性（构造使然）
            assertEquals(
                "干净模拟器非模拟器域应零命中: ${nonEmulatorFindings.map { it.ruleId }}",
                0, nonEmulatorFindings.size,
            )
        } else {
            // 真机（可能 ROOT/作弊）：允许真阳性，禁止 mem 全零伪影；定性必须由 A 级证据支撑
            val prologueMem = report.collectorResults.flatMap { it.findings }
                .filter { it.ruleId.startsWith("integrity.prologue") }
                .map { it.raw["mem"] ?: "" }
            assertTrue("textRead 退化伪影", prologueMem.all { m -> m.any { c -> c != '0' } })
            if (report.verdict.conclusive) {
                assertTrue("定性必须由 A 级证据支撑", report.verdict.evidenceVector.isNotEmpty())
            }
        }
        assertEquals(ScanOrchestrator.expectedCollectors(ScanTier.L2), report.collectorResults.map { it.collector }.toSet())
        assertEquals(12, report.collectorResults.size)
        assertTrue("L2 时延预算超限: ${report.elapsedMs}ms", report.elapsedMs < 10_000) // 模拟器宽放（真机 100ms 预算在 8.3 验证）
        // 回归记录用：全量 findings + 判定一行打印（logcat System.out）；
        // mem.*/mount.* 附 detail（OEM 形态取证——HyperOS overlay FP 诊断引入）
        val runId = InstrumentationRegistry.getArguments().getString("scanRun") ?: "manual"
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,48}")))
        val coverage = report.coverage
        val rows = coverage.collectors.joinToString(",") { "${it.id.name}:${it.status.name}:${it.reason.name}" }
        val all = report.collectorResults.flatMap { it.findings } + report.extraFindings
        val findings = all.joinToString(";") {
            val key = "${it.ruleId}(${it.confidence})"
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
