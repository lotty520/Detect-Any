package com.detectany.collectors.screenshare

import android.os.Build
import android.os.Bundle
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.DebugEnvironment
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import com.detectany.selfguard.SelfGuardService
import java.io.File
import org.junit.Test

/** DBG-FR-005/007. Library test APK only. Never instantiate the application scanner. */
class DebuggerWindowTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val args = InstrumentationRegistry.getArguments()

    @Test fun isolatedWindows() {
        check(context.packageName == "com.detectany.collectors.screenshare.test")
        val nonce = args.getString("windowToken")
        val role = args.getString("windowThread") ?: "worker"
        require(role == "main" || role == "worker")
        require(nonce == null || nonce.matches(Regex("[0-9a-f]{24}")))
        val engine = DetectionEngine(
            listOf(ScreenShareCollector(context)),
            RulesEngine(BundledRuleSet.ruleSet),
        )
        try {
            observe(engine, "baseline", role)
            // An ordinary test invocation never waits for or starts a debugger.
            if (nonce == null) return
            for (phase in listOf("first", "second", "detached")) {
                val gate = File(context.cacheDir, "window-$nonce-$phase")
                val deadline = SystemClock.elapsedRealtime() + 60_000
                while (!gate.exists()) {
                    check(SystemClock.elapsedRealtime() < deadline) { "Host window timed out" }
                    Thread.sleep(25)
                }
                check(gate.delete())
                observe(engine, phase, role)
            }
        } finally {
            engine.shutdown()
        }
    }

    // Exactly one native call per window. The same result supplies the actual runtime ABI.
    private fun runtimeAbi(role: String): String {
        var abi = ""
        val step = Runnable {
            check((Looper.myLooper() == Looper.getMainLooper()) == (role == "main"))
            abi = ProbeJni.compiledAbi()
        }
        if (role == "main") instrumentation.runOnMainSync(step) else step.run()
        check(abi == if (Process.is64Bit()) "arm64-v8a" else "armeabi-v7a")
        return abi
    }

    private fun observe(engine: DetectionEngine, phase: String, role: String) {
        val abi = runtimeAbi(role)
        val start = SystemClock.elapsedRealtime()
        var trace = "unknown"
        val guard = SelfGuardService(
            signatureSha256 = { null }, dexCrc = { null },
            expectedSignature = null, expectedDexCrc = null,
            tracerPid = {
                SelfGuardService.readTracerPid().also {
                    trace = when {
                        it < 0 -> "unknown"
                        it == 0L -> "absent"
                        else -> "present"
                    }
                }
            },
        )
        val own = guard.inspect()
        check(own.all { it.ruleId == "selfguard.tracer_pid" && it.confidence == Confidence.B })
        check(own.size == if (trace == "present") 1 else 0)
        val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion, null, abi)
        val report = engine.scan(input, extraFindings = own)
        val elapsed = SystemClock.elapsedRealtime() - start
        val c12 = report.collectorResults.single()
        check(c12.collector == CollectorId.C12_SCREEN_SHARE)
        val model = ReportPresenter.present(report)
        val environment = model.debugEnvironment
        check(environment == DebugEnvironment.from(c12))
        check(environment == null || environment.adbConnected == null && environment.adbAuthorized == null)
        val indices = report.findings.indices.filter { report.findings[it].ruleId == "selfguard.tracer_pid" }
        val risk = model.riskTypes.singleOrNull { it.code == "R204" }
        check(risk?.evidenceIndices.orEmpty() == indices && indices.size == own.size)
        val json = ReportExporter.export(report, nowMs = 1)
        check("debugEnvironment" !in json && "debuggerAttached" !in json)
        check(ReportExporter.readRedacted(json).riskTypes == model.riskTypes)

        // Only bounded states and aggregate counts may leave this process.
        val result = listOf(
            phase, Build.VERSION.SDK_INT, abi, role, BundledRuleSet.ruleSet.version,
            c12.status.name, environment?.appDebuggable ?: "unknown",
            environment?.debuggerAttached ?: "unknown", trace, indices.size,
            model.riskScore, report.findings.size, elapsed,
        ).joinToString(" ")
        instrumentation.sendStatus(2, Bundle().apply { putString("debugWindow", result) })
    }
}
