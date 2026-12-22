package com.detectany.app

import android.os.Bundle
import android.os.Process
import android.system.OsConstants
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.app.ui.groupByThreat
import com.detectany.collectors.fsprobe.MountAnalyzer
import com.detectany.collectors.fsprobe.MountEntry
import com.detectany.collectors.fsprobe.MountInfoParser
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt in with -e hybridReview 1. All comparisons are local to the target app. */
class HybridMountReviewTest {
    private val inst = InstrumentationRegistry.getInstrumentation()

    private fun emit(line: String) {
        inst.sendStatus(2, Bundle().apply { putString("hybridReview", line) })
    }

    private fun stat(result: StatOutcome) = when (result) {
        is StatOutcome.Ok -> if (OsConstants.S_ISDIR(result.mode.toInt())) "directory" else "file"
        is StatOutcome.Errno -> "${result.state}_${result.code}"
    }

    private fun fsType(path: String): String {
        val result = SyscallJni.statfsSvc(path)
        return if (result[0] == 0L) result[2].toUInt().toString(16) else "unavailable"
    }

    private fun label(framework: String?) = when (framework) {
        null -> "none"
        "magisk", "apatch" -> framework
        else -> "other"
    }

    @Test
    fun compareAppViews() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("hybridReview") == "1")
        val context = inst.targetContext
        assertEquals(context.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val target = "/system/etc"
        val lines = File("/proc/self/mountinfo").readLines()
        val entries = MountInfoParser.parse(lines)
        assertTrue(entries.isNotEmpty())
        assertEquals(lines.size, entries.size)
        val overlays = entries.filter { it.mountPoint == target && it.fstype == "overlay" }
        val named = overlays.filter { it.source == "APatch" }
        val backing = named.count { entry ->
            entry.superOpts.any { option ->
                option.startsWith("lowerdir=") && option.removePrefix("lowerdir=").split(':').any {
                    it.endsWith("/reqable-magisk/system/etc")
                }
            }
        }
        val mounts = File("/proc/self/mounts").readLines()
        assertTrue(mounts.isNotEmpty())
        assertTrue(mounts.all { it.split(' ').size >= 6 })
        val corroborating = mounts.count { it.startsWith("APatch $target overlay ") }
        emit("rows=${entries.size} overlay=${overlays.size} source=${named.size} backing=$backing mounts=$corroborating")
        emit("statfs etc=${fsType(target)} system=${fsType("/system")} bin=${fsType("/system/bin")}")

        for ((label, path) in listOf(
            "module" to "/sys/module/hybridmount",
            "state" to "/sys/module/hybridmount/initstate",
            "control" to "/sys/module/overlay",
            "absent" to "/sys/module/detectany_missing_control",
            "modules" to "/proc/modules",
        )) {
            val libc = stat(JniSyscallBackend.statLibc(path))
            val svc = stat(JniSyscallBackend.statSvc(path))
            emit("$label exists=${File(path).exists()} libc=$libc svc=$svc")
        }

        // Consume one ordinary L2. Never repeat a behavior call to obtain a diagnostic.
        val report = ScanOrchestrator(context).scan(ScanTier.L2)
        val results = report.collectorResults
        fun row(id: CollectorId) = results.single { it.collector == id }.also {
            assertEquals(CollectorResult.Status.OK, it.status)
        }
        val c2 = row(CollectorId.C2_MOUNT)
        val c6 = row(CollectorId.C6_MEMORY_MAP)
        val c8 = row(CollectorId.C8_BEHAVIOR)
        val rule = "mount.overlay.${target.hashCode().toUInt()}"
        val hits = c2.findings.filter { it.ruleId == rule && it.raw["mountPoint"] == target }
        emit("targets=${hits.size} c6=${c6.findings.size} c8=${c8.findings.size}")
        // Require the independently confirmed Pixel fixture only when explicitly requested.
        if (InstrumentationRegistry.getArguments().getString("expectHybrid") == "1") {
            assertEquals(1, named.size)
            assertEquals(1, backing)
            assertEquals(1, corroborating)
            assertEquals("match", c2.meta["systemEtcStatfs"])
            val groups = groupByThreat(ReportPresenter.present(report).findings)
            val json = JSONObject(ReportExporter.export(report)).getJSONArray("findings")
            val exported = (0 until json.length()).map { json.getJSONObject(it) }
            fun checkEvidence(key: String, id: String): JSONObject {
                val item = groups.single { it.key == key }.findings.single { it.ruleId == id }
                val data = exported.single { it.getString("ruleId") == id }
                assertEquals(key, data.getString("framework"))
                assertEquals("C", data.getString("confidence"))
                assertEquals(item.detail, data.getString("detail"))
                val raw = data.getJSONObject("raw")
                assertEquals(item.raw.keys, raw.keys().asSequence().toSet())
                item.raw.forEach { (k, v) -> assertEquals(v, raw.getString(k)) }
                return raw
            }
            val overlay = checkEvidence("apatch", rule)
            assertEquals("APatch", overlay.getString("source"))
            assertEquals("match", overlay.getString("statfs"))
            assertEquals(setOf("source", "statfs", "mountPoint", "fstype"), overlay.keys().asSequence().toSet())
            val module = checkEvidence("hybridmount", "path.hybridmount.module_dir")
            assertEquals("/sys/module/hybridmount", module.getString("path"))
            assertEquals(5, report.verdict.frameworkScores["hybridmount"])
            emit("groups=verified export=verified statfs=match hybridPoints=5")
        }
        hits.singleOrNull()?.let { hit ->
            val points = report.verdict.frameworkScores["magisk"] ?: 0
            emit("grade=${hit.confidence} framework=${label(hit.framework)} magiskPoints=$points")
            if (overlays.size == 1 && backing == 1) {
                // Replay only the parsed row. No filesystem changes or additional scans.
                val original = named.single()
                val neutral = original.copy(superOpts = original.superOpts.map {
                    it.replace("/reqable-magisk/system/etc", "/control/system/etc")
                })
                val analyzer = MountAnalyzer()
                fun replay(entry: MountEntry) =
                    label(analyzer.analyze(listOf(entry), overlaySources = BundledSignatureDb.db.overlaySources)
                        .single { it.ruleId == rule }.framework)
                val initial = replay(original)
                val renamed = replay(neutral)
                assertEquals("apatch", initial)
                assertEquals(initial, renamed)
                emit("replay=$initial renamed=$renamed")
            }
        }
        val reboot = c8.meta["ksuRet"].orEmpty()
        val ksu = when {
            reboot.startsWith("undetermined=seccomp;") -> "filtered"
            reboot.startsWith("ret=-1;") -> "EPERM"
            else -> "otherOrUnknown"
        }
        val legacy = when (c8.meta["legacyPrctlRet"]) {
            "-22" -> "EINVAL"
            null -> "unavailable"
            else -> "other"
        }
        emit("ksu=$ksu legacy=$legacy")
        emit(requireNotNull(apatchDiagnostic(true, "hybrid", results)))
    }
}
