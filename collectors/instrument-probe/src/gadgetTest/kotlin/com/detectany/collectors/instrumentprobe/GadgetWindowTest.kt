package com.detectany.collectors.instrumentprobe

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.nativeplatform.ProcSelfReads
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import org.json.JSONObject
import org.junit.Test

/** DBG-FR-008/009/010. Optional library test APK only. No service or external target. */
class GadgetWindowTest {
    private val runner = InstrumentationRegistry.getInstrumentation()
    private val context = runner.targetContext
    private val dir = File(context.codeCacheDir, UUID.randomUUID().toString())

    @Test fun isolated() {
        val active = when (InstrumentationRegistry.getArguments().getString("window")) {
            "active" -> true
            "control" -> false
            else -> return
        }
        check(context.packageName == "com.detectany.collectors.instrumentprobe.test")
        val flags = context.applicationInfo.flags
        check(flags and ApplicationInfo.FLAG_TEST_ONLY != 0 && flags and ApplicationInfo.FLAG_DEBUGGABLE != 0)
        check(context.checkSelfPermission("android.permission.INTERNET") == PackageManager.PERMISSION_DENIED)
        val abi = ProbeJni.compiledAbi()
        check(abi == "arm64-v8a")
        check(dir.mkdir())
        // Record successful input reads without exporting paths, identifiers or thread names.
        var readableMaps = false
        var readableThreads = 0
        val collector = InstrumentProbeCollector(
            mapsLines = {
                ProcSelfReads.readLines("/proc/self/maps").also { lines ->
                    readableMaps = lines.any { it.isNotBlank() }
                }
            },
            threadComms = {
                ProcSelfReads.threadComms().also { if (it.isNotEmpty()) readableThreads++ }
            },
            dbusPorts = { emptyList() },
        )
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion, null, abi)
        fun sample(phase: String) {
            readableMaps = false
            readableThreads = 0
            val report = engine.scan(input)
            val result = report.collectorResults.single()
            check(result.collector == CollectorId.C9_INSTRUMENTATION)
            check(result.status == CollectorResult.Status.OK && readableMaps && readableThreads == 2)
            val model = ReportPresenter.present(report)
            val indices = report.findings.indices.filter {
                report.findings[it].category == Finding.Category.INSTRUMENTATION
            }
            val risk = model.riskTypes.singleOrNull { it.code == "R203" }
            check(risk?.evidenceIndices.orEmpty() == indices)
            val readBack = ReportExporter.readRedacted(ReportExporter.export(report, nowMs = 1))
            check(readBack.riskTypes == model.riskTypes && readBack.riskScore == model.riskScore)
            val ids = report.findings.joinToString(",") {
                check(it.ruleId.matches(Regex("frida\\.[A-Za-z0-9._-]{1,48}")))
                it.ruleId + "/" + it.confidence.name
            }.ifEmpty { "-" }
            val counts = listOf("mapsHits", "threadHits", "rwxHits", "dbusHits")
                .joinToString(",") { result.meta.getValue(it).toInt().toString() }
            emit("$phase ${input.apiLevel} $abi ${BundledRuleSet.ruleSet.version} " +
                "${model.riskScore} ${report.verdict.conclusive} $counts $ids " +
                indices.joinToString(",").ifEmpty { "-" })
        }
        try {
            sample("baseline")
            val library = prepare()
            if (active) {
                System.load(library.absolutePath)
                emit("loaded")
                check(File(dir, "ready").readText() == "ready")
                emit("ready")
            }
            for (i in 1..3) {
                val receipt = File(dir, "seen$i")
                check(!receipt.exists())
                System.load(File(dir, "libwindow$i.so").absolutePath)
                if (active) {
                    val deadline = SystemClock.elapsedRealtime() + 2_000L
                    while (receipt.length() == 0L && SystemClock.elapsedRealtime() < deadline) Thread.sleep(10)
                    check(receipt.length() == 1L && receipt.readText() == i.toString()) { "Event not observed" }
                } else check(!receipt.exists())
                emit(if (active) "observed $i" else "control $i")
                if (i < 3) sample(if (i == 1) "first" else "repeat")
            }
        } finally {
            engine.shutdown()
            check(dir.deleteRecursively())
        }
    }

    private fun prepare(): File {
        fun copy(asset: String, name: String): File {
            val file = File(dir, name)
            context.assets.open(asset).use { input ->
                file.outputStream().use { out ->
                    check(file.setReadOnly())
                    input.copyTo(out)
                }
            }
            return file
        }
        for (i in 1..3) copy("window$i.bin", "libwindow$i.so")
        copy("window.js", "window.js")
        val library = copy("gadget.bin", "libfrida-gadget.so")
        val sha = MessageDigest.getInstance("SHA-256")
        library.inputStream().buffered().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val n = input.read(buffer)
                if (n == -1) break
                sha.update(buffer, 0, n)
            }
        }
        check(sha.digest().joinToString("") { "%02x".format(it) } ==
            "5e89eb45fdbf7606ae45b2f7436c287baa1bf0752f8d0022c3aa5bbf5711cf9b")
        val interaction = JSONObject().put("type", "script").put("path", "window.js")
            .put("parameters", JSONObject().put("directory", dir.absolutePath))
        File(dir, "libfrida-gadget.config").writeText(JSONObject().put("interaction", interaction).toString())
        return library
    }

    private fun emit(value: String) {
        runner.sendStatus(2, Bundle().apply { putString("gadgetWindow", value) })
    }
}
