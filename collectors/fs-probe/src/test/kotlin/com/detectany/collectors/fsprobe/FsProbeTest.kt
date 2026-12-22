package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanTier
import com.detectany.core.model.SignatureEntries
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallBackend
import com.detectany.core.nativeplatform.TriplePathExecutor
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Test path comparisons and mount parsing. */
class FsProbeTest {

    private val ok = StatOutcome.Ok(7, 42, 0x8000, 1000, 1000, 123, 1700000000)

    private class FixedBackend(vararg val pair: Pair<String, Pair<StatOutcome, StatOutcome>>) : SyscallBackend {
        override fun statLibc(path: String) = pair.first { it.first == path }.second.second
        override fun statSvc(path: String) = pair.first { it.first == path }.second.first
        override fun existenceSvc(path: String) = statSvc(path).state
    }

    private val javaView = TriplePathExecutor.JavaStatView { path ->
        if (path.contains("ramdisk")) ok.copy(dev = -1, ino = -1, uid = -1, gid = -1) else StatOutcome.Errno(2)
    }

    private val input = com.detectany.core.model.ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    @Test
    fun deniedDirectoryIsNotMissingOrHooked() {
        val entry = defaultPathEntries().first().copy(path = "/data/adb")
        val denied = StatOutcome.Errno(13)
        val paths = PathProbeCollector(
            listOf(entry), TriplePathExecutor(FixedBackend(entry.path to (denied to denied)), { ok }),
        )
        val result = paths.collect(input)
        assertTrue(result.findings.isEmpty())
        assertEquals(CollectorResult.Status.BLOCKED, result.status)
        assertEquals("1", result.meta["inaccessible"])
        assertEquals("0", result.meta["absent"])
    }

    @Test
    fun pathCoverageCountsOnlyScheduledEntriesAndPreservesHits() {
        val missing = StatOutcome.Errno(2)
        val denied = StatOutcome.Errno(1)
        val backend = FixedBackend("/present" to (ok to ok), "/absent" to (missing to missing), "/denied" to (denied to denied))
        val entries = listOf("/present", "/absent", "/denied").map { path ->
            defaultPathEntries().first().copy(
                path = path, id = path.drop(1), confidence = if (path == "/denied") Confidence.C else Confidence.B,
            )
        }
        val collector = PathProbeCollector(entries, TriplePathExecutor(backend, { backend.statSvc(it) }))
        val full = collector.collect(input)
        assertEquals(CollectorResult.Status.DEGRADED, full.status)
        assertEquals(PathCoverage(1, 1, 1, 0), PathCoverage.from(full))
        assertEquals("present", full.findings.single().ruleId)
        val quick = collector.collect(input.copy(tier = ScanTier.L1))
        assertEquals(CollectorResult.Status.OK, quick.status)
        assertEquals(PathCoverage(1, 1, 0, 0), PathCoverage.from(quick))
        assertEquals(full, collector.collect(input.copy(tier = ScanTier.L3)))
    }

    @Test
    fun emptyFailedAndDeniedPlansNeverClaimFullCoverage() {
        val missing = StatOutcome.Errno(20)
        val ioError = StatOutcome.Errno(5)
        val backend = FixedBackend("/absent" to (missing to missing), "/error" to (ioError to ioError))
        val entries = listOf("/absent", "/error", "/throws").map { defaultPathEntries().first().copy(path = it, confidence = Confidence.C) }
        val collector = PathProbeCollector(entries, TriplePathExecutor(backend, javaView))
        val partial = collector.collect(input)
        assertTrue(partial.findings.isEmpty())
        assertEquals(PathCoverage(0, 1, 2, 2), PathCoverage.from(partial))
        val empty = collector.collect(input.copy(tier = ScanTier.L1))
        assertEquals(CollectorResult.Status.BLOCKED, empty.status)
        assertEquals(PathCoverage(0, 0, 0, 0), PathCoverage.from(empty))
    }

    @Test
    fun c1_existingPathYieldsEntryFinding() {
        val backend = FixedBackend("/debug_ramdisk/zygisk/monitor.sock" to (ok to ok))
        val collector = PathProbeCollector(
            paths = defaultPathEntries().filter { it.path == "/debug_ramdisk/zygisk/monitor.sock" },
            executor = TriplePathExecutor(backend, javaView),
        )
        val result = collector.collect(input)
        assertEquals(CollectorResult.Status.OK, result.status)
        assertEquals(1, result.findings.size)
        assertEquals("path.zygisk.monitor", result.findings[0].ruleId)
        assertEquals(Confidence.C, result.findings[0].confidence)
        assertEquals("zygisknext", result.findings[0].framework)
    }

    @Test
    fun c1_svcLibcMismatchYieldsStrongHookFinding() {
        // Simulate a changed libc result.
        val backend = FixedBackend("/system/bin/su" to (ok to ok.copy(size = 0)))
        val collector = PathProbeCollector(
            paths = defaultPathEntries().filter { it.path == "/system/bin/su" },
            executor = TriplePathExecutor(backend, javaView),
        )
        val result = collector.collect(input)
        val strong = result.findings.first { it.ruleId.startsWith("triple.svc_libc") }
        assertEquals(Confidence.A, strong.confidence)
        assertEquals(FindingCategory.HOOK, strong.category)
    }

    @Test
    fun c1_missingPathNoFindings() {
        val backend = FixedBackend("/system/bin/su" to (StatOutcome.Errno(2) to StatOutcome.Errno(2)))
        val collector = PathProbeCollector(
            paths = defaultPathEntries().filter { it.path == "/system/bin/su" },
            executor = TriplePathExecutor(backend, javaView),
        )
        assertEquals(0, collector.collect(input).findings.size)
    }

    // ---- C2 mountinfo ----

    private val mountLines = listOf(
        "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue",
        "39 38 0:22 / /debug_ramdisk rw,relatime - tmpfs tmpfs rw",
        "40 39 0:23 / /debug_ramdisk/pts rw - devpts devpts rw",
        "41 39 0:24 / /debug_ramdisk/.magisk rw - tmpfs magisk rw",
        "104 30 253:7 / /data rw - ext4 /dev/block/bootdevice/by-name/userdata rw",
        "180 30 0:51 / /mnt/expand rw - tmpfs tmpfs rw",
    )

    @Test
    fun c2_parsesMountInfo() {
        val entries = MountInfoParser.parse(mountLines)
        assertEquals(6, entries.size)
        assertEquals("/mnt2", entries[0].mountPoint)
        assertEquals("ext3", entries[0].fstype)
        assertEquals("rw", entries[0].mountOpts[0])
        assertEquals("tmpfs", entries[1].fstype)
        assertEquals("tmpfs", entries[1].fstype)
    }

    @Test
    fun c2_detectsMagiskResidueAndDebugRamdisk() {
        val findings = MountAnalyzer().analyze(MountInfoParser.parse(mountLines))
        assertTrue(findings.any { it.ruleId == "mount.source_magisk" && it.confidence == Confidence.C })
        assertTrue(findings.any { it.ruleId == "mount.debug_ramdisk" })
    }

    @Test
    fun c2_overlayYieldsBFinding() {
        val lines = listOf("50 30 0:60 / /system/overlay ro - overlay overlay ro,lowerdir=/data/adb/overlay")
        val findings = MountAnalyzer().analyze(MountInfoParser.parse(lines))
        val f = findings.first { it.ruleId.startsWith("mount.overlay") }
        assertEquals(Confidence.B, f.confidence)
    }

    @Test
    fun c2_tooCleanMountsYieldAntiDetect() {
        val analyzer = MountAnalyzer(baselineMountCount = 100)
        val findings = analyzer.analyze(MountInfoParser.parse(mountLines)) // Four mounts fall below the baseline threshold.
        val f = findings.first { it.ruleId == "mount.too_clean" }
        assertEquals(FindingCategory.ANTI_DETECT_PRESENT, f.category)
        assertEquals(Confidence.B, f.confidence)
    }

    @Test
    fun c2_stDevDeviationYieldsFinding() {
        val analyzer = MountAnalyzer(expectedStDev = mapOf("/sys" to 20L))
        val findings = analyzer.analyze(emptyList(), mapOf("/sys" to 21L)) // Observed application layout.
        val f = findings.first { it.ruleId == "mount.stdev_deviation./sys" }
        // Device numbers can vary across boots.
        assertEquals(Confidence.C, f.confidence)
    }

    @Test
    fun c2_cleanEnvironmentNoFindings() {
        val lines = listOf(
            "104 30 253:7 / /data rw - ext4 /dev/block/... rw",
            "32 1 0:21 / / rw - ext4 /dev/block/... ro",
        )
        assertEquals(0, MountAnalyzer().analyze(MountInfoParser.parse(lines)).size)
    }

    // Registered filesystems.

    private val cleanFsLines = listOf(
        "nodev\tsysfs",
        "nodev\trootfs",
        "nodev\ttmpfs",
        "\text4",
        "nodev\tfunctionfs",
    )

    // Avoid native statfs calls in the host fixture.
    private val plainMount = listOf("104 30 253:7 / /mnt/test rw - ext4 /dev/block/... rw")

    private val module = SignatureEntries.PathEntry(
        "path.example.module_dir", "/data/adb/modules/example", "example", Confidence.C, FindingCategory.HOOK,
    )
    private val compilerMount = "2 1 254:1 /adb/modules/example/bin/dex2oat64 " +
        "/apex/com.android.art/bin/dex2oat64 ro - f2fs /dev/block/dm-1 rw"
    private val caDir = "/apex/com.android.conscrypt/cacerts"
    private val caMount = "3 1 0:39 / $caDir rw - tmpfs tmpfs rw"

    @Test
    fun c2_moduleRootUsesDatabaseWithBaselineAndDeduplicatesArchitectures() {
        val result = MountCollector(
            mountInfoReader = { listOf(compilerMount, compilerMount.replace("64", "32"), compilerMount) },
            filesystemsReader = { cleanFsLines },
            baselineLookup = { SignatureEntries.DeviceBaselineEntry("test", 1) },
            deviceModel = { "test" },
            statSampler = { null },
            pathEntries = listOf(module),
        ).collect(input)
        assertEquals(CollectorResult.Status.OK, result.status)
        val hit = result.findings.single()
        assertEquals("mount.art_compiler.example", hit.ruleId)
        assertEquals(Confidence.C, hit.confidence)
        assertEquals("example", hit.framework)
        assertEquals(FindingCategory.HOOK, hit.category)
        assertEquals(module.id, hit.raw["pathSignature"])
        val fullRoot = MountInfoParser.parse(listOf(compilerMount.replace("/adb/", "/data/adb/")))
        assertEquals(hit, MountAnalyzer().analyze(fullRoot, pathEntries = listOf(module)).single())
    }

    @Test
    fun c2_rejectsUnregisteredOrUnrelatedCompilerMounts() {
        val analyzer = MountAnalyzer()
        assertTrue(analyzer.analyze(MountInfoParser.parse(listOf(compilerMount))).isEmpty())
        val unrelated = listOf(
            compilerMount.replace("example", "example_other"),
            compilerMount.replace("/adb/", "/vendor/adb/"),
            compilerMount.replaceFirst("64", "32"),
            compilerMount.replace("/apex/", "/product/"),
            compilerMount.replace("example/bin", "example/sub/bin"),
            compilerMount.replace("/adb/modules/example/bin/dex2oat64", "/"),
            compilerMount.replace("dex2oat64", "dex2oat64.bak"),
        )
        assertTrue(analyzer.analyze(MountInfoParser.parse(unrelated), pathEntries = listOf(module)).isEmpty())
    }

    @Test
    fun c2_systemCaOverrideIsGenericAndDeduplicated() {
        val legacy = caMount.replace(caDir, "/system/etc/security/cacerts")
        val analyzer = MountAnalyzer()
        for (rows in listOf(listOf(legacy), listOf(caMount, legacy, caMount))) {
            val hit = analyzer.analyze(MountInfoParser.parse(rows)).single()
            assertEquals("mount.system_ca_tmpfs", hit.ruleId)
            assertEquals(Confidence.C, hit.confidence)
            assertEquals(null, hit.framework)
            assertEquals(FindingCategory.NETWORK_MITM, hit.category)
            assertEquals(setOf("mountPoint", "fstype"), hit.raw.keys)
        }
    }

    @Test
    fun c2_ignoresOrdinaryPartitionsAndOtherCertificateDirectories() {
        val rows = listOf(
            caMount.replace("tmpfs", "ext4"),
            caMount.replace(caDir, "/data/misc/user/0/cacerts-added"),
            caMount.replace(caDir, "$caDir.other"),
            caMount.replace(caDir, "$caDir/file"),
            caMount.replace(caDir, "/apex/com.android.conscrypt"),
            "invalid",
        )
        assertTrue(MountAnalyzer().analyze(MountInfoParser.parse(rows)).isEmpty())
    }

    @Test
    fun c2_susfsRegisteredYieldsFinding() {
        val collector = MountCollector(
            mountInfoReader = { plainMount },
            filesystemsReader = { cleanFsLines + "nodev\tsusfs" },
            statSampler = { null },
        )
        val result = collector.collect(input)
        val f = result.findings.first { it.ruleId == "fs.susfs" }
        assertEquals(Confidence.B, f.confidence)
        assertEquals("susfs", f.framework)
        assertEquals(FindingCategory.ROOT_KERNEL, f.category)
    }

    @Test
    fun c2_baselineLookupActivatesTooClean() {
        // Use the model-specific minimum when available.
        val baseline = SignatureEntries.DeviceBaselineEntry(model = "TestModel", mountCountMin = 200, stDev = emptyMap())
        val collector = MountCollector(
            mountInfoReader = { plainMount }, // Only four entries against a minimum of 200.
            filesystemsReader = { cleanFsLines },
            baselineLookup = { m -> if (m == "TestModel") baseline else null },
            deviceModel = { "TestModel" },
            statSampler = { null },
        )
        val result = collector.collect(input)
        val f = result.findings.first { it.ruleId == "mount.too_clean" }
        assertEquals(Confidence.B, f.confidence)
    }

    @Test
    fun c2_baselineMissKeepsSilent() {
        // No baseline means no count verdict.
        val collector = MountCollector(
            mountInfoReader = { plainMount },
            filesystemsReader = { cleanFsLines },
            baselineLookup = { null },
            deviceModel = { "UnknownModel" },
            statSampler = { null },
        )
        val result = collector.collect(input)
        assertTrue(result.findings.none { it.ruleId == "mount.too_clean" })
    }

    @Test
    fun c2_cleanProcFilesystemsNoSusfsFinding() {
        val collector = MountCollector(
            mountInfoReader = { plainMount },
            filesystemsReader = { cleanFsLines },
            statSampler = { null },
        )
        val result = collector.collect(input)
        assertTrue(result.findings.none { it.ruleId.startsWith("fs.") })
    }

    @Test
    fun c2_procFilesystemsUnreadableDegradesGracefully() {
        val collector = MountCollector(
            mountInfoReader = { plainMount },
            filesystemsReader = { throw java.io.FileNotFoundException("/proc/filesystems") },
            statSampler = { null },
        )
        val result = collector.collect(input)
        assertTrue(result.findings.none { it.ruleId.startsWith("fs.") })
    }
}

private typealias FindingCategory = com.detectany.core.model.Finding.Category
