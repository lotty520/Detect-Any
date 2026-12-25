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
import com.detectany.feature.report.RootCorrelation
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

    /** Separate, unscored controls for the bundled configuration. Never execute a target. */
    @Test
    fun compareConfiguredPaths() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("hybridReview") == "1")
        assertEquals(inst.targetContext.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val entries = BundledSignatureDb.toEntries().paths.filter { it.id.startsWith("path.su.") }
        fun observe(label: String, path: String) {
            val file = File(path)
            val svc = JniSyscallBackend.statSvc(path)
            val libc = JniSyscallBackend.statLibc(path)
            emit("path=$label svc=${stat(svc)} libc=${stat(libc)} " +
                "javaExists=${file.exists()} javaExecutable=${file.canExecute()}")
        }
        emit("bundled=${BundledSignatureDb.db.version} configured=${entries.size}")
        observe("shellControl", "/system/bin/sh")
        observe("toolControl", "/system/bin/toybox")
        observe("missingControl", "/system/bin/detectany_missing_control")
        entries.forEachIndexed { index, entry ->
            // Emit only the ordinal for nonstandard IDs, never the path or a private label.
            val label = entry.id.takeIf { it.matches(Regex("path[.]su[.][a-z0-9_]{1,40}")) } ?: "entry$index"
            observe(label, entry.path)
        }
    }

    // Historical standalone controls are not part of an APR scan or its evidence.
    @Test fun compareStandaloneControls() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("hybridReview") == "1")
        assertEquals(inst.targetContext.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val target = "/system/etc"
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
    }

    @Test
    fun compareAppViews() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("hybridReview") == "1")
        val context = inst.targetContext
        assertEquals(context.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val target = "/system/etc"
        val args = InstrumentationRegistry.getArguments()
        val tier = if (args.getString("deepReview") == "1") ScanTier.L3 else ScanTier.L2
        val capture = RootReview { File("/proc/self/mountinfo").readLines() }
        val scanner = ScanOrchestrator(context, capture::readMounts)
        val db = scanner.signatureSnapshot()
        fun version() = ReviewVersion(tier, scanner.signatureSnapshot().version,
            com.detectany.core.rules.BundledRuleSet.ruleSet.version)
        val input = com.detectany.core.model.ScanInput(tier, android.os.Build.VERSION.SDK_INT,
            context.applicationInfo.targetSdkVersion, null, null)
        val enabled = args.getString("aprReview") == "1"
        val (report, snapshot) = requireNotNull(capture.run(version().copy(db = db.version), ::version, {
            if (enabled) observeDirectory(input, listOf(moduleFixture)) else DirectoryObservation(Visibility.OFF)
        }) { scanner.scan(tier) })
        val c2Result = report.collectorResults.singleOrNull { it.collector == CollectorId.C2_MOUNT }
        val lines = snapshot.lines
        if (enabled) {
            val abi = if (Process.is64Bit()) android.os.Build.SUPPORTED_64_BIT_ABIS.firstOrNull()
                else android.os.Build.SUPPORTED_32_BIT_ABIS.firstOrNull()
            val processAbi = abi?.takeIf { it in listOf("arm64-v8a", "armeabi-v7a") } ?: "unknown"
            val usable = c2Result != null && c2Result.status != CollectorResult.Status.BLOCKED &&
                !lines.isNullOrEmpty() && MountInfoParser.parse(lines).size == lines.size
            emit("context abi=$processAbi launch=instrumented grant=unknown excluded=unknown")
            if (!usable) {
                emit("apr tier=$tier component=${snapshot.directory.state} layout=unknown")
                return
            }
            val dir = snapshot.directory
            emit("layout baseline=${snapshot.layout(false, db)} candidate=${snapshot.layout(true, db)} " +
                "stability=${snapshot.stable ?: "unchecked"}")
            emit("apr tier=$tier db=${snapshot.version.db} rules=${snapshot.version.rules} " +
                "component=${dir.state} nativeDiff=${dir.nativeDiff} javaDiff=${dir.javaDiff}")
        }
        requireNotNull(lines)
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
        // Standalone controls only. Never use a separate view to complete the frozen mount pair.
        val mounts = File("/proc/self/mounts").readLines()
        assertTrue(mounts.isNotEmpty())
        assertTrue(mounts.all { it.split(' ').size >= 6 })
        val corroborating = mounts.count { it.startsWith("APatch $target overlay ") }
        emit("rows=${entries.size} overlay=${overlays.size} source=${named.size} backing=$backing mounts=$corroborating")

        val results = report.collectorResults
        fun row(id: CollectorId) = results.single { it.collector == id }.also {
            assertEquals(CollectorResult.Status.OK, it.status)
        }
        val c2 = row(CollectorId.C2_MOUNT)
        val c6 = row(CollectorId.C6_MEMORY_MAP)
        val c8 = row(CollectorId.C8_BEHAVIOR)
        val rule = "mount.overlay.${target.hashCode().toUInt()}"
        // Attribute only evidence referenced by this single L2. Keep paths and property values local.
        val model = ReportPresenter.present(report)
        val root = model.rootCorrelation
        val refs = root?.evidenceIndices.orEmpty()
        val findings = report.findings
        if (enabled && args.getString("rootReplay") == "1") {
            val replays = replayRootEvidence(report, input, mountReplay = args.getString("mountReplay") == "1")
            check(snapshot.version == version())
            replays.forEach { r ->
                emit("projection=${r.projection} score=${r.score} conclusive=${r.conclusive} " +
                    "removed=${r.removed} root=${r.level} refs=${r.references} mount=${r.mount} hidden=${r.hidden}")
            }
        }
        val labels = refs.map { index ->
            val finding = findings[index]
            assertEquals(finding.ruleId, model.findings[index].ruleId)
            when (finding.ruleId) {
                rule -> "targetOverlay"
                "mount.native_pair" -> "nativePair"
                "mount.devpts_shape" -> "devptsShape"
                "mount.overlay_view" -> "overlayView"
                "path.hybridmount.module_dir" -> "moduleDir"
                "fs.susfs" -> "registeredFs"
                "prop.zygisk_denylists" -> "denylistProperty"
                "prop.magisk_version" -> "versionProperty"
                "prop.verified_boot_lie" -> "bootMismatch"
                "behavior.ksu_supercall", "behavior.apatch_supercall" -> "kernel"
                else -> when {
                    finding.ruleId.startsWith("path.su.") -> "suFile"
                    finding.ruleId.startsWith("mount.art_compiler.") -> "artKnown"
                    finding.ruleId == "mount.art_data_override" -> "artAnonymous"
                    else -> "other"
                }
            } + "-${finding.confidence}"
        }
        fun count(id: CollectorId, ruleId: String) = findings.count { it.collector == id && it.ruleId == ruleId }
        val pair = root?.mount.orEmpty()
        assertEquals(refs.size, refs.distinct().size)
        val artFindings = findings.indices.filter { index ->
            val f = findings[index]
            f.collector == CollectorId.C2_MOUNT &&
                (f.ruleId.startsWith("mount.art_compiler.") || f.ruleId == "mount.art_data_override")
        }
        val artRefs = refs.filter { it in artFindings }
        val claims = count(CollectorId.C13_ATTESTATION, "attest.software_root_hardware_claim")
        emit("artRefs=${artRefs.size} softwareClaims=$claims hiddenRefs=${root?.concealment.orEmpty().size}")
        emit("artFindings=${artFindings.size}")
        assertTrue(refs.none { findings[it].collector == CollectorId.C13_ATTESTATION })
        if (tier == ScanTier.L2) assertEquals(0, claims)
        args.getString("expectArt")?.let { expected ->
            assertEquals(expected.toInt(), artFindings.size)
            assertEquals(artFindings, artRefs.sorted())
            val exported = JSONObject(ReportExporter.export(report)).getJSONArray("findings")
            for (index in artFindings) {
                val hit = findings[index]
                assertTrue(index in requireNotNull(root).traces)
                assertEquals("C", hit.confidence.name)
                assertEquals(1, count(CollectorId.C2_MOUNT, hit.ruleId))
                val raw = (0 until exported.length()).map { exported.getJSONObject(it) }
                    .single { it.getString("ruleId") == hit.ruleId }.getJSONObject("raw")
                val keys = if (hit.ruleId == "mount.art_data_override") setOf("mountPoint", "evidence")
                    else setOf("mountPoint", "evidence", "pathSignature")
                assertEquals(keys, raw.keys().asSequence().toSet())
                keys.forEach { key -> assertEquals(hit.raw[key], raw.getString(key)) }
                emit("artExport=verified")
            }
        }
        val nativeRule = "mount.native_pair"
        val devpts = c2.meta["devptsShape"] == "match"
        val overlayView = c2.meta["overlayView"] == "match"
        val stats = c2.meta["nativeStats"] == "match"
        val shapeCount = count(CollectorId.C2_MOUNT, "mount.devpts_shape")
        val viewCount = count(CollectorId.C2_MOUNT, "mount.overlay_view")
        emit("devpts=$devpts nativeStats=$stats overlayView=$overlayView shapeCount=$shapeCount viewCount=$viewCount")
        args.getString("expectMountChecks")?.let { profile ->
            assertTrue(profile in setOf("native", "overlay", "none"))
            assertEquals(profile == "native", devpts)
            assertEquals(profile == "native", stats)
            assertEquals(profile == "overlay", overlayView)
            assertEquals(0, shapeCount)
            assertEquals(0, viewCount)
        }
        val nativeCount = count(CollectorId.C2_MOUNT, nativeRule)
        if (enabled) {
            val baseline = snapshot.layout(false, db)
            if (baseline != Layout.UNKNOWN) assertEquals(if (baseline == Layout.PRIMARY) 1 else 0, nativeCount)
            assertTrue(report.findings.none { it.ruleId.contains(moduleFixture.id) })
            assertTrue(!ReportExporter.export(report).contains(moduleFixture.path))
            val moduleSeen = count(CollectorId.C1_PATH, "path.hybridmount.module_dir")
            emit("roles module=$moduleSeen exactOverlay=${named.size} type=${c2.meta["systemEtcStatfs"] == "match"} " +
                "fileProvider=$backing independentHost=unknown backend=unknown")
        }
        emit("tier=$tier nativePair=$nativeCount score=${report.verdict.riskScore} conclusive=${report.verdict.conclusive}")
        args.getString("expectNativePair")?.let { expected ->
            assertEquals(expected.toInt(), nativeCount)
            if (nativeCount == 1) {
                val config = requireNotNull(BundledSignatureDb.db.mountPair)
                val parent = entries.single { it.mountPoint == config.parentPoint }
                val child = entries.single { it.mountPoint == config.childPoint }
                assertEquals(parent.mountId, child.parentId)
                assertEquals(config.source, parent.source)
                assertEquals(config.source, child.source)
                assertEquals(config.parentType, parent.fstype)
                assertEquals(config.childType, child.fstype)
                assertEquals(1, labels.count { it == "nativePair-C" })
                val index = findings.indexOfFirst { it.ruleId == nativeRule }
                assertTrue(index in requireNotNull(root).traces)
                assertEquals(config.framework, findings[index].framework)
                val exported = JSONObject(ReportExporter.export(report)).getJSONArray("findings")
                val hit = (0 until exported.length()).map { exported.getJSONObject(it) }
                    .single { it.getString("ruleId") == nativeRule }
                assertEquals("C", hit.getString("confidence"))
                assertEquals(config.source, hit.getJSONObject("raw").getString("source"))
                assertEquals(3, hit.getJSONObject("raw").length())
                emit("nativePair=verified export=verified")
            }
        }
        emit("mountPair=${pair.size} admitted=${root?.mountConfirmed}")
        emit("root=${root?.level} refs=${labels.joinToString(",")} coverage=${report.coverage.state} " +
            "module=${count(CollectorId.C1_PATH, "path.hybridmount.module_dir")} " +
            "bootMismatch=${count(CollectorId.C3_PROPERTY, "prop.verified_boot_lie")} " +
            "kernelMarks=${c8.meta.keys.count { it.startsWith("root.") }}")
        val hits = c2.findings.filter { it.ruleId == rule && it.raw["mountPoint"] == target }
        emit("targets=${hits.size} c6=${c6.findings.size} c8=${c8.findings.size}")
        // Require the independently confirmed Pixel fixture only when explicitly requested.
        if (args.getString("expectHybrid") == "1") {
            // Only the explicitly selected Pixel 8 fixture has this attestation baseline.
            if (args.getString("expectArt") == "1") {
                assertEquals(if (tier == ScanTier.L3) 1 else 0, claims)
                assertEquals(RootCorrelation.Level.SUSPECTED, requireNotNull(root).level)
                assertTrue(root.concealment.isEmpty())
                assertTrue(!root.mountConfirmed)
                assertEquals("mount.art_compiler.lsposed", findings[artRefs.single()].ruleId)
            }
            assertEquals(setOf("path.hybridmount.module_dir", rule), pair.map { findings[it].ruleId }.toSet())
            assertEquals(1, named.size)
            assertEquals(1, backing)
            assertEquals(1, corroborating)
            assertEquals("match", c2.meta["systemEtcStatfs"])
            val groups = groupByThreat(model.findings)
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
