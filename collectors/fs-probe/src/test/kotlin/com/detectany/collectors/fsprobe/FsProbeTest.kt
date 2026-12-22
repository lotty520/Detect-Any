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

    @Test fun kernelModuleRequiresADirectoryAndFullScan() {
        val path = "/sys/module/example"
        val entry = SignatureEntries.PathEntry("path.example", path, "example", Confidence.C, FindingCategory.ROOT_KERNEL)
        fun run(stat: StatOutcome, tier: ScanTier = ScanTier.L2): CollectorResult {
            val backend = FixedBackend(path to (stat to stat))
            return PathProbeCollector(listOf(entry), TriplePathExecutor(backend) { stat }).collect(input.copy(tier = tier))
        }
        val directory = ok.copy(mode = 0x41ed)
        assertTrue(run(directory, ScanTier.L1).findings.isEmpty())
        for (tier in listOf(ScanTier.L2, ScanTier.L3)) {
            val hit = run(directory, tier).findings.single()
            assertEquals("example", hit.framework)
            assertEquals(Confidence.C, hit.confidence)
        }
        assertTrue(run(ok).findings.isEmpty())
        assertTrue(run(StatOutcome.Errno(2)).findings.isEmpty())
        val denied = run(StatOutcome.Errno(13))
        assertTrue(denied.findings.isEmpty())
        assertEquals(PathCoverage(0, 0, 1, 0), PathCoverage.from(denied))
    }

    // ---- C2 mountinfo ----

    // FR-001: replay the observed read-only lower chains, independent of the device model.
    private val vendorOverlays = listOf(
        "/system/app" to "/mnt/vendor/mi_ext/system/app/:/product/pangu/system/app/:/system/app",
        "/system/priv-app" to "/mnt/vendor/mi_ext/system/priv-app/:/product/pangu/system/priv-app/:/system/priv-app",
        "/system/framework" to "/product/pangu/system/framework/:/system/framework",
        "/system/etc/sysconfig" to "/mnt/vendor/mi_ext/system/etc/sysconfig/:/system/etc/sysconfig",
        "/system/etc/permissions" to "/mnt/vendor/mi_ext/system/etc/permissions/:/product/pangu/system/etc/permissions/:/system/etc/permissions",
        "/system_ext/etc/permissions" to "/mnt/vendor/mi_ext/system_ext/etc/permissions:/system_ext/etc/permissions",
    ).mapIndexed { i, (target, layers) ->
        "${50 + i} 30 0:60 / $target ro,relatime - overlay overlay ro,seclabel,lowerdir=$layers"
    }

    @Test fun stockSystemOverlaysKeepMountCountWithoutFindings() {
        val result = MountCollector(
            mountInfoReader = { vendorOverlays }, filesystemsReader = { emptyList() },
            deviceModel = { "unspecified" }, statSampler = { null }, baselineLookup = { null },
        ).collect(input)
        assertEquals(CollectorResult.Status.OK, result.status)
        assertEquals("6", result.meta["mounts"])
        assertEquals(emptyList(), result.findings)
    }

    @Test fun stockOverlayExceptionRequiresExactReadOnlyLayout() {
        val row = vendorOverlays.first()
        fun analyze(other: String) = MountAnalyzer().analyze(
            MountInfoParser.parse(listOf(row, other)), overlaySources = mapOf("APatch" to "apatch"),
        ).single()
        for (other in listOf(
            row.replace(" / /system/app ", " /sub /system/app "),
            row.replace("/system/app", "/system/other"),
            row.replace("ro,relatime", "rw,relatime"),
            row.replace("ro,seclabel", "rw,seclabel"),
            row.replace("overlay overlay", "overlay unknown"),
            row.replace("mi_ext", "mi_ext_other"),
            row.replace("lowerdir=", "lowerdir=/unrecognized:"),
            row.replace("/product/pangu/system/app/:", ""),
            row.substringBefore("lowerdir="),
            row + ":/system/other",
            row + ",lowerdir=/other",
            row + ",upperdir=/data/local/tmp",
            row + ",workdir=/data/local/tmp",
        )) assertEquals(Confidence.C, analyze(other).confidence, other)
        val provider = analyze(row.replace("overlay overlay", "overlay APatch"))
        assertEquals("apatch", provider.framework)
        assertEquals(Confidence.C, provider.confidence)
        val module = analyze(row + ",upperdir=/data/adb/modules/demo")
        assertEquals(Confidence.B, module.confidence)
        assertEquals(provider.ruleId, module.ruleId)
        assertEquals("mount.overlay.2084400048", module.ruleId)
    }

    private val etcOverlay = "393 40 0:40 / /system/etc rw - overlay APatch " +
        "ro,lowerdir=/mnt/staging/reqable-magisk/system/etc:/system/etc"

    @Test fun overlayAttributionUsesOnlyTheConfiguredExactSource() {
        val sources = mapOf("APatch" to "apatch")
        fun collect(row: String, baseline: Boolean = false) = MountCollector(
            mountInfoReader = { listOf(row) }, filesystemsReader = { emptyList() },
            deviceModel = { "test" }, statSampler = { null },
            baselineLookup = { if (baseline) SignatureEntries.DeviceBaselineEntry("test", 1) else null },
            overlaySources = sources,
            statfsSampler = { longArrayOf(0, 0, 0x794c7630, 4096, 1) },
        ).collect(input).findings
        val hit = collect(etcOverlay).single()
        assertEquals("mount.overlay.2084404003", hit.ruleId)
        assertEquals("apatch", hit.framework)
        assertEquals("APatch", hit.raw["source"])
        assertEquals(Confidence.C, hit.confidence)
        assertEquals(hit, collect(etcOverlay.replace("reqable-magisk", "control"), true).single())
        assertTrue("staging" !in hit.toString())
        for (source in listOf("APatch2", "apatch", "xAPatch", "/APatch")) {
            val generic = collect(etcOverlay.replace("APatch", source)).single()
            assertEquals(null, generic.framework)
            assertTrue("source" !in generic.raw)
        }
        val strong = collect(etcOverlay.replace("/mnt/staging", "/data/adb/modules")).single()
        assertEquals(Confidence.B, strong.confidence)
        assertEquals("apatch", strong.framework)
        assertTrue(collect(etcOverlay.replace("overlay APatch", "ext4 APatch")).isEmpty())
        assertTrue(collect(etcOverlay.replace("APatch", "overlay").replace("/system/etc", "/product/etc")).isEmpty())
    }

    @Test fun systemEtcStatfsCorroboratesWithoutScoringOrGuessing() {
        val calls = mutableListOf<String>()
        fun sample(rows: List<String>, read: () -> LongArray): CollectorResult {
            calls.clear()
            val result = MountCollector(
                mountInfoReader = { rows }, filesystemsReader = { emptyList() },
                statSampler = { null }, deviceModel = { "test" },
                statfsSampler = { calls += it; read() },
                overlaySources = mapOf("APatch" to "apatch"),
            ).collect(input)
            assertEquals(CollectorResult.Status.OK, result.status)
            return result
        }
        fun checkOne(expected: String, read: () -> LongArray) {
            val result = sample(listOf(etcOverlay), read)
            assertEquals(listOf("/system/etc"), calls)
            val hit = result.findings.single()
            assertEquals("apatch", hit.framework)
            assertEquals(Confidence.C, hit.confidence)
            assertEquals(expected, result.meta["systemEtcStatfs"])
            assertEquals(expected, hit.raw["statfs"])
        }
        checkOne("match") { longArrayOf(0, 0, 0x794c7630, 4096, 1) }
        checkOne("mismatch") { longArrayOf(0, 0, 0xef53, 4096, 1) }
        checkOne("unavailable") { longArrayOf(1, 13, 0, 0, 0) }
        checkOne("unavailable") { longArrayOf(0) }
        checkOne("unavailable") { throw SecurityException() }
        checkOne("unavailable") { throw UnsatisfiedLinkError() }
        for (rows in listOf(emptyList(), listOf(etcOverlay, etcOverlay),
            listOf(etcOverlay.replace("overlay APatch", "unknown other")))) {
            val result = sample(rows) { error("unexpected call") }
            assertTrue(calls.isEmpty())
            assertEquals("unavailable", result.meta["systemEtcStatfs"])
            assertTrue(result.findings.none { it.ruleId.startsWith("mount.fstype_cross.") })
        }
        val old = sample(listOf("1 0 1:1 / /system ro - ext4 test ro")) {
            longArrayOf(0, 0, 0x794c7630, 4096, 1)
        }
        assertEquals(listOf("/system"), calls)
        assertTrue(old.findings.single().ruleId.startsWith("mount.fstype_cross."))
    }

    @Test
    fun magiskRequiresAnEntireSourceLabel() {
        for (source in listOf("APatch", "not-magisk", "magisk2", "/mnt/magisk", "overlay")) {
            val row = etcOverlay.replace("APatch", source)
            val hit = MountAnalyzer().analyze(MountInfoParser.parse(listOf(row))).single()
            assertEquals(null, hit.framework)
            assertEquals(Confidence.C, hit.confidence)
        }
        for (source in listOf("magisk", "Magisk")) {
            val row = "1 0 0:1 / /mnt/test rw - tmpfs $source rw"
            val hit = MountAnalyzer().analyze(MountInfoParser.parse(listOf(row))).single()
            assertEquals("mount.source_magisk", hit.ruleId)
        }
    }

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
