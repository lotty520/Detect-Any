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

    private val su = SignatureEntries.PathEntry(
        "path.su.fixture", "/fixture/bin/su", null, Confidence.C, FindingCategory.ROOT_USERSPACE,
    )

    @Test fun defaultsDoNotReintroduceSu() {
        assertTrue(defaultPathEntries().none { it.id.startsWith("path.su.") })
    }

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

    @Test fun fullPathsRetainPermissionAndFileKindOnce() {
        val targets = listOf(su, su.copy(path = "/other"))
        val executable = ok.copy(mode = 0x8040)
        val denied = StatOutcome.Errno(13)
        val backend = FixedBackend(su.path to (executable to executable), "/other" to (denied to denied))
        val source = PathProbeCollector(targets, TriplePathExecutor(backend, backend::statSvc))
        val observed = source.observeFull(targets)
        assertEquals(su.id, observed.collect(input).findings.single().ruleId)
        assertEquals(listOf(4, 1), observed.observation)
        assertEquals(CollectorResult.Status.BLOCKED, observed.collect(input).status)
        kotlin.test.assertFailsWith<IllegalArgumentException> { source.observeFull(targets.reversed()) }
    }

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
        val backend = FixedBackend(su.path to (ok to ok.copy(size = 0)))
        val collector = PathProbeCollector(
            paths = listOf(su),
            executor = TriplePathExecutor(backend, javaView),
        )
        val result = collector.collect(input)
        val strong = result.findings.first { it.ruleId.startsWith("triple.svc_libc") }
        assertEquals(Confidence.A, strong.confidence)
        assertEquals(FindingCategory.HOOK, strong.category)
    }

    @Test
    fun c1_missingPathNoFindings() {
        val backend = FixedBackend(su.path to (StatOutcome.Errno(2) to StatOutcome.Errno(2)))
        val collector = PathProbeCollector(
            paths = listOf(su),
            executor = TriplePathExecutor(backend, javaView),
        )
        assertEquals(0, collector.collect(input).findings.size)
    }

    @Test fun suUsesExistingStatOncePerFullScanAndPreservesCoverage() {
        var svcCalls = 0
        var libcCalls = 0
        var javaCalls = 0
        var current: StatOutcome = ok.copy(mode = 0x81ed)
        val backend = object : SyscallBackend {
            override fun statSvc(path: String) = current.also { svcCalls++ }
            override fun statLibc(path: String) = current.also { libcCalls++ }
        }
        val probe = PathProbeCollector(listOf(su), TriplePathExecutor(backend) { javaCalls++; current })
        assertTrue(probe.collect(input.copy(tier = ScanTier.L1)).findings.isEmpty())
        assertEquals(listOf(0, 0, 0), listOf(svcCalls, libcCalls, javaCalls))
        for ((i, tier) in listOf(ScanTier.L2, ScanTier.L3).withIndex()) {
            val result = probe.collect(input.copy(tier = tier))
            assertEquals(su.id, result.findings.single().ruleId)
            assertEquals(Confidence.C, result.findings.single().confidence)
            assertEquals(List(3) { i + 1 }, listOf(svcCalls, libcCalls, javaCalls))
        }
        for (mode in listOf(0x41edL, 0xc1ffL, 0x81a4L, 0x11ffL)) {
            current = ok.copy(mode = mode)
            val result = probe.collect(input)
            assertTrue(result.findings.isEmpty())
            assertEquals(PathCoverage(1, 0, 0, 0), PathCoverage.from(result))
        }
        for (errno in listOf(2, 13, 5)) {
            current = StatOutcome.Errno(errno)
            val result = probe.collect(input)
            assertTrue(result.findings.isEmpty())
            assertEquals(when (errno) {
                2 -> PathCoverage(0, 1, 0, 0)
                13 -> PathCoverage(0, 0, 1, 0)
                else -> PathCoverage(0, 0, 1, 1)
            }, PathCoverage.from(result))
        }
        val broken = PathProbeCollector(listOf(su), TriplePathExecutor(FixedBackend(), javaView))
        assertEquals(PathCoverage(0, 0, 1, 1), PathCoverage.from(broken.collect(input)))
    }

    @Test fun suDirectHitSurvivesDeniedOrConflictingSecondaryView() {
        val file = ok.copy(mode = 0x8001)
        fun check(other: StatOutcome) = PathProbeCollector(listOf(su), TriplePathExecutor(
            FixedBackend(su.path to (file to other))) { file }).collect(input).findings
        assertEquals(su.id, check(StatOutcome.Errno(13)).single().ruleId)
        assertEquals(setOf(su.id, "triple.svc_libc.${su.id}"), check(ok).map { it.ruleId }.toSet())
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
            val result = run(directory, tier)
            assertEquals(entry.id, result.meta["root.0"])
            val hit = result.findings.single()
            assertEquals("example", hit.framework)
            assertEquals(Confidence.C, hit.confidence)
        }
        for (other in listOf(entry, entry.copy(id = "path.other"), entry.copy(path = "/sys/module/other"))) {
            val backend = FixedBackend(path to (directory to directory))
            val result = PathProbeCollector(listOf(entry, other), TriplePathExecutor(backend) { directory }).collect(input)
            assertTrue(result.findings.isNotEmpty())
            assertTrue(result.meta.keys.none { it.startsWith("root.") })
        }
        assertTrue(run(ok).findings.isEmpty())
        assertTrue(run(StatOutcome.Errno(2)).findings.isEmpty())
        val denied = run(StatOutcome.Errno(13))
        assertTrue(denied.findings.isEmpty())
        assertEquals(PathCoverage(0, 0, 1, 0), PathCoverage.from(denied))
    }

    // ---- C2 mountinfo ----

    private val viewRoot = "1 0 0:1 / / ro - rootfs rootfs ro"
    private val vendorBase = "30 1 1:2 / /vendor ro - ext4 disk ro"
    private val vendorTop = "2 30 0:3 / /vendor ro - overlay overlay ro,lowerdir=/vendor"

    private fun partitionScan(rows: List<String>, sample: (String) -> LongArray) = MountCollector(
        mountInfoReader = { rows }, filesystemsReader = { emptyList() },
        deviceModel = { "fixture" }, stDevPaths = emptyList(), statfsSampler = sample,
    ).collect(input)

    @Test fun partitionReplayPreservesOnlyVisibleConflicts() {
        val near = vendorTop.replace("=/vendor", "=/data/adb_backup")
        val real = vendorTop.replace("=/vendor", "=/data/adb/modules/demo")
        val rows = listOf(
            listOf(vendorBase), listOf(vendorTop.replace("2 30 ", "2 1 ")),
            listOf(near.replace("2 30 ", "2 1 ")), listOf(vendorBase, vendorTop),
            listOf(vendorBase, near), listOf(vendorBase, real), listOf(vendorBase),
        )
        for (reverse in listOf(false, true)) {
            val results = rows.mapIndexed { i, branch ->
                val table = listOf(viewRoot) + branch
                partitionScan(if (reverse) table.reversed() else table) {
                    longArrayOf(0, 0, if (i == 0) 0xef53 else 0x794c7630, 4096, 1)
                }.also {
                    assertEquals(CollectorResult.Status.OK, it.status)
                    assertEquals(table.size.toString(), it.meta["mounts"])
                }
            }
            assertEquals(listOf("", "C", "C", "C", "C", "B", "B"),
                results.map { it.findings.joinToString("") { f -> f.confidence.name } })
            assertEquals("ext4", results.last().findings.single().raw["claimed"])
        }
    }

    @Test fun partitionVisibilityFollowsParentsRatherThanOrderOrIds() {
        val third = "5 2 0:4 / /vendor ro - erofs test ro"
        val newRoot = "7 1 0:5 / / ro - ext4 test ro"
        val exposed = "8 7 0:6 / /vendor ro - f2fs test ro"
        fun check(expected: Set<Long>, vararg rows: String) {
            val table = MountInfoParser.parse(rows.toList())
            for (order in listOf(table, table.reversed())) {
                assertEquals(expected, visiblePartitions(order).map { it.mountId }.toSet(), rows.toList().toString())
            }
        }
        for (parent in listOf(0, 1, 999)) {
            check(setOf(1, 5), viewRoot.replace("1 0 ", "1 $parent "), vendorBase, vendorTop, third)
        }
        check(setOf(7), viewRoot, newRoot, vendorBase, vendorTop)
        check(setOf(7, 8), viewRoot, newRoot, vendorBase, vendorTop, exposed)
        check(emptySet(), vendorBase)
        check(emptySet(), viewRoot, newRoot, newRoot.replace("7 1", "6 1"))
        check(emptySet(), viewRoot.replace("1 0 ", "1 30 "), vendorBase)
        check(emptySet(), viewRoot.replace("1 0 ", "0 0 "), vendorBase)
        check(setOf(1), viewRoot, vendorTop)
        check(setOf(1), viewRoot, vendorBase, vendorBase)
        check(setOf(1), viewRoot, vendorBase, vendorTop, third.replace("5 2 ", "5 30 "))
        check(setOf(1), viewRoot, vendorBase, vendorTop, third.replace("5 2 ", "5 5 "))
        check(setOf(1), viewRoot, vendorBase.replace("30 1 ", "30 2 "), vendorTop)
        check(setOf(1), viewRoot, vendorBase.replace("30 1 ", "-1 1 "))
        check(setOf(1), viewRoot, vendorBase.replace("30 1 ", "30 0 "))
        check(setOf(1), viewRoot, vendorBase.replace("/vendor", "/vendor_extra"), vendorTop)
    }

    @Test fun partitionSamplingIsLocalOnceAndNeverFallsBack() {
        val data = "4 1 1:3 / /data rw - ext4 disk rw"
        val calls = mutableListOf<String>()
        fun scan(vararg rows: String, value: () -> LongArray): CollectorResult {
            calls.clear()
            return partitionScan(listOf(viewRoot, vendorBase) + rows) { calls += it; value() }
        }
        val actual = longArrayOf(0, 0, 0xef53, 4096, 1)
        val conflict = scan(vendorTop) { actual }
        assertEquals(listOf("/vendor"), calls)
        assertEquals("overlay", conflict.findings.single { it.ruleId.startsWith("mount.fstype_cross.") }.raw["claimed"])
        for (bad in listOf(longArrayOf(0), longArrayOf(0, 5, 1, 0, 0), longArrayOf(1, 13, 0, 0, 0))) {
            assertEquals(Confidence.C, scan(vendorTop) { bad }.findings.single().confidence)
            assertEquals(listOf("/vendor"), calls)
        }
        assertEquals(Confidence.C, scan(vendorTop) { throw SecurityException() }.findings.single().confidence)
        assertEquals(listOf("/vendor"), calls)
        scan(vendorTop.replace("- overlay", "- unknown")) { actual }
        assertTrue(calls.isEmpty())
        scan(vendorTop, "bad row") { actual }
        assertTrue(calls.isEmpty())
        val hidden = scan("7 1 1:9 / / ro - rootfs disk ro") { actual }
        assertTrue(calls.isEmpty() && hidden.findings.isEmpty())
        val local = scan(vendorTop, vendorTop, data) { longArrayOf(0, 0, 0x794c7630, 0, 0) }
        assertEquals(listOf("/data"), calls)
        assertEquals("/data", local.findings.single { it.ruleId.startsWith("mount.fstype_cross.") }.raw["mountPoint"])
    }

    @Test fun incompleteTableCannotProvePartitionConflict() {
        val scan = partitionScan(listOf(viewRoot, vendorBase, vendorTop, "broken")) {
            longArrayOf(0, 0, 0x794c7630, 4096, 1)
        }
        assertEquals(CollectorResult.Status.DEGRADED, scan.status)
        assertEquals(listOf(Confidence.C), scan.findings.map { it.confidence })
    }

    @Test fun tmpfsMagicMatchesLinuxAndUnavailableSamplesDoNotScore() {
        fun scan(value: LongArray) = MountCollector(
            mountInfoReader = { listOf("1 0 0:23 / / rw - tmpfs tmpfs rw") },
            filesystemsReader = { emptyList() }, deviceModel = { "test" },
            stDevPaths = emptyList(), statfsSampler = { value },
        ).collect(input).also { assertEquals(CollectorResult.Status.OK, it.status) }.findings
        assertTrue(scan(longArrayOf(0, 0, 0x01021994, 4096, 1)).isEmpty())
        assertTrue(scan(longArrayOf(1, 2, 0, 0, 0)).isEmpty())
        assertTrue(scan(longArrayOf(0, 0, 0x01021997, 4096, 1)).single().ruleId.startsWith("mount.fstype_cross."))
    }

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
        fun sample(
            rows: List<String>,
            expected: CollectorResult.Status = CollectorResult.Status.OK,
            read: () -> LongArray,
        ): CollectorResult {
            calls.clear()
            val result = MountCollector(
                mountInfoReader = { rows }, filesystemsReader = { emptyList() },
                statSampler = { null }, deviceModel = { "test" },
                statfsSampler = { calls += it; read() },
                overlaySources = mapOf("APatch" to "apatch"),
            ).collect(input)
            assertEquals(expected, result.status)
            return result
        }
        fun checkOne(expected: String, read: () -> LongArray) {
            val result = sample(listOf(etcOverlay), read = read)
            assertEquals(listOf("/system/etc"), calls)
            val hit = result.findings.single()
            assertEquals("apatch", hit.framework)
            assertEquals(Confidence.C, hit.confidence)
            assertEquals(hit.ruleId, result.meta["root.0"])
            assertEquals(expected, result.meta["systemEtcStatfs"])
            assertEquals(expected, hit.raw["statfs"])
        }
        checkOne("match") { longArrayOf(0, 0, 0x794c7630, 4096, 1) }
        checkOne("mismatch") { longArrayOf(0, 0, 0xef53, 4096, 1) }
        checkOne("unavailable") { longArrayOf(1, 13, 0, 0, 0) }
        checkOne("unavailable") { longArrayOf(0) }
        checkOne("unavailable") { throw SecurityException() }
        checkOne("unavailable") { throw UnsatisfiedLinkError() }
        val malformed = "394 393 invalid / /system/etc ro - overlay overlay ro"
        for (badRow in listOf(malformed, "bad unrelated row")) {
            val partial = sample(listOf(etcOverlay, badRow), CollectorResult.Status.DEGRADED) { error("incomplete snapshot") }
            assertTrue(calls.isEmpty())
            val trace = partial.findings.single()
            assertEquals("apatch", trace.framework)
            assertEquals(trace.ruleId, partial.meta["root.0"])
            assertEquals("unavailable", partial.meta["systemEtcStatfs"])
            assertEquals("unavailable", trace.raw["statfs"])
        }
        for (rows in listOf(emptyList(), listOf(etcOverlay, etcOverlay),
            listOf(etcOverlay.replace("overlay APatch", "unknown other")))) {
            val status = if (rows.isEmpty()) CollectorResult.Status.BLOCKED else CollectorResult.Status.OK
            val result = sample(rows, status) { error("unexpected call") }
            assertTrue(calls.isEmpty())
            assertEquals("unavailable", result.meta["systemEtcStatfs"])
            assertTrue(result.findings.none { it.ruleId.startsWith("mount.fstype_cross.") })
        }
        val old = sample(listOf(viewRoot, "2 1 1:1 / /system ro - ext4 test ro")) {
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

    @Test fun nativeMountPairRequiresUnambiguousRowsInOneSnapshot() {
        val pair = SignatureEntries.MountPair("Provider", "fixture", "/work", "tmpfs", "/work/pts", "devpts")
        val parent = "45 2 0:36 / /work rw,relatime - tmpfs Provider rw,seclabel"
        val child = "46 45 0:37 / /work/pts rw,relatime - devpts Provider rw,seclabel"
        var snapshot = listOf(child, parent)
        fun collector(config: SignatureEntries.MountPair?) = MountCollector(
            mountInfoReader = { snapshot }, filesystemsReader = { emptyList() },
            deviceModel = { "fixture" }, stDevPaths = emptyList(), mountPair = config,
            statfsSampler = { error("No new filesystem queries") },
        )
        assertTrue(collector(null).collect(input).findings.isEmpty())
        val probe = collector(pair)
        val result = probe.collect(input)
        val finding = result.findings.single()
        assertEquals("mount.native_pair", finding.ruleId)
        assertEquals(finding.ruleId, result.meta["root.0"])
        assertEquals(Confidence.C, finding.confidence)
        assertEquals("fixture", finding.framework)
        assertEquals(mapOf("mountPoint" to "/work", "source" to "Provider", "fstype" to "tmpfs"), finding.raw)
        for (rows in listOf(
            listOf(parent), listOf(child), listOf(parent, child, "malformed"),
            listOf(parent, child, parent.replace("45 ", "55 ")),
            listOf(parent, child, child.replace("46 ", "56 ")),
            listOf(parent, child, child.replace("/work/pts", "/other")),
            listOf(parent.replace("Provider", "provider"), child),
            listOf(parent.replace("tmpfs", "overlay"), child),
            listOf(parent, child.replace("Provider", "ProviderX")),
            listOf(parent, child.replace("devpts", "tmpfs")),
            listOf(parent, child.replace("46 45", "46 2")),
            listOf(parent, child.replace("46 45", "45 45")),
            listOf(parent, child.replace(" / ", " /sub ")),
            listOf(parent.replace("45 2", "45 46"), child),
        )) {
            snapshot = rows
            val rejected = probe.collect(input)
            val expected = if ("malformed" in rows) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK
            assertEquals(expected, rejected.status)
            assertTrue(rejected.findings.none { it.ruleId == finding.ruleId }, rows.toString())
        }
        val other = "12 2 0:21 / /etc rw - overlay Other rw"
        snapshot = listOf(parent, child, other)
        assertEquals(finding.ruleId, probe.collect(input).meta["root.1"])
        snapshot = snapshot + "bad"
        assertTrue(probe.collect(input).findings.single().ruleId.startsWith("mount.overlay."))
    }

    @Test fun compatiblePairNeverSplicesTablesOrScoresTwice() {
        val main = SignatureEntries.MountPair("Provider", "fixture", "/main", "tmpfs", "/main/pts", "devpts")
        val alt = main.copy(parentPoint = "/alt", childPoint = "/alt/pts")
        val a = "45 2 0:36 / /alt rw - tmpfs Provider rw"
        val b = "46 45 0:37 / /alt/pts rw - devpts Provider rw"
        val c = "50 2 0:36 / /main rw - tmpfs Provider rw"
        val d = "51 50 0:37 / /main/pts rw - devpts Provider rw"
        fun evaluate(vararg rows: String) = MountCollector(
            mountInfoReader = { rows.toList() }, filesystemsReader = { emptyList() },
            deviceModel = { "fixture" }, stDevPaths = emptyList(), mountPair = main,
            alternateLayouts = listOf(alt),
        ).collect(input).findings.filter { it.ruleId == "mount.native_pair" }
        assertEquals("/alt", evaluate(b, a).single().raw["mountPoint"])
        assertEquals(evaluate(a, b), evaluate(b, a))
        assertEquals(evaluate(c, d), evaluate(a, b, d, c))
        assertEquals("/main", evaluate(a, b, c, d).single().raw["mountPoint"])
        assertTrue(evaluate(a, d).isEmpty())
        assertTrue(evaluate(a, b, a).isEmpty())
        assertTrue(evaluate(a, b, c.replace("50", "45")).isEmpty())
        assertTrue(evaluate(a, b, "malformed").isEmpty())
        assertTrue(evaluate(a, b.replace("46 45", "46 2")).isEmpty())
    }

    @Test fun overlayStrengthRequiresAnUnambiguousLayerOption() {
        fun grade(options: String) = MountAnalyzer().analyze(
            MountInfoParser.parse(listOf("4 1 0:1 / /system ro - overlay overlay ro,$options")),
        ).single().confidence
        for (value in listOf(
            "lowerdir=/data/adb", "lowerdir=/vendor:/data/adb/m:/system",
            "lowerdir=/data/adb/demo\\040folder", "upperdir=/data/adb/m", "workdir=/data/adb",
            "lowerdir=/data/adb/x\\054y", "lowerdir=/data/adb/x\\072y",
            "lowerdir=/other\\:x:/data/adb", "upperdir=/data/adb/m,lowerdir=::",
            "upperdir=/invalid,upperdir=/other,workdir=/data/adb",
            "upperdir=/data/adb/m,workdir=../bad", "lowerdir=/data/adb/m,other=bad\\777",
        )) assertEquals(Confidence.B, grade(value), value)
        for (value in listOf(
            "other=/data/adb", "lowerdir=/data/adb_backup", "workdir=/product/data/adblock",
            "lowerdir=./data/adb", "upperdir=/data/adb/.", "lowerdir=/data/adb//m",
            "lowerdir=/data/adb/../x", "lowerdir=/data/adb/", "upperdir=/data/adb:m",
            "lowerdir=/data/adb::/vendor", "lowerdir=/data/adb:", "lowerdir=:/data/adb",
            "lowerdir=/data/adb,lowerdir=/other", "upperdir=/data/adb,upperdir=/other",
            "workdir=/data/adb,workdir", "lowerdir=/other\\:/data/adb",
            "lowerdir=/other\\072/data/adb", "x=/other\\,upperdir=/data/adb",
            "x=/other\\134,workdir=/data/adb", "x=/other\\054upperdir=/data/adb",
            "upperdir=/data/adb/\\777", "upperdir=/data/adb/x\\", "upperdir=/data/adb/\\04",
            "upperdir=/data/adb/" + "x".repeat(4096), "lowerdir=/data/adb/x junk",
            "lowerdir=/data/adb/" + "\u6587".repeat(1400), // Three UTF-8 bytes per character.
        )) assertEquals(Confidence.C, grade(value), value.take(80))
    }

    @Test fun ambiguousOverlayRetainsOriginalAlertAndIndependentNamedSource() {
        for (point in listOf("/product", "/oem", "/product/app", "/oem/app", "/system")) {
            for (source in listOf("overlay", "APatch")) {
                val row = "5 1 0:3 / $point ro - overlay $source ro,lowerdir=/product/data/adblock"
                val result = MountCollector(
                    mountInfoReader = { listOf(viewRoot, row) }, filesystemsReader = { emptyList() },
                    deviceModel = { "fixture" }, stDevPaths = emptyList(), statfsSampler = { longArrayOf() },
                    overlaySources = mapOf("APatch" to "apatch"),
                ).collect(input)
                val hit = result.findings.single()
                assertEquals(Confidence.C, hit.confidence)
                assertTrue("upperdir" !in hit.raw)
                assertEquals(if (source == "APatch") "apatch" else null, hit.framework)
                assertEquals(if (source == "APatch") hit.ruleId else null, result.meta["root.0"])
            }
        }
    }

    @Test fun rootEligibilityIsPerMountEvenWhenIdsCollide() {
        val options = listOf("lowerdir=/data/adb/m", "upperdir=/data/adb_fake/m", "other=/data/adb/m",
            "workdir=/data/adb/../d", "upperdir=/data/adb/a,upperdir=/other", "lowerdir=/other",
            "upperdir=/data/adb/x", "workdir=/data/adb", "lowerdir=/vendor")
        val lines = options.mapIndexed { index, opts ->
            val source = if (index == options.lastIndex) "APatch" else "APatch2"
            "50 30 0:60 / /system/overlay ro - overlay $source ro,$opts"
        }
        val result = MountCollector(mountInfoReader = { lines }, filesystemsReader = { emptyList() },
            deviceModel = { "fixture" }, stDevPaths = emptyList(), overlaySources = mapOf("APatch" to "apatch"),
        ).collect(input)
        assertEquals(1, result.findings.map { it.ruleId }.distinct().size)
        assertEquals(options.size, result.findings.size)
        assertEquals(Confidence.B, result.findings.first().confidence)
        assertEquals(setOf("root.6", "root.7", "root.8"), result.meta.keys.filter { it.startsWith("root.") }.toSet())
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

    private val activeArt = "10 9 254:17 / /apex/com.android.art ro,nodev - ext4 /dev/block/dm-17 ro"
    private val versionArt = activeArt.replaceFirst("10 ", "11 ").replace("art ro", "art@360527560 ro")
    private val dataMount = "20 1 254:1 / /data rw,nodev - f2fs /dev/block/dm-1 rw"
    private val childArt = compilerMount.replaceFirst("2 1 ", "30 10 ")
    private val visibleRoot = "1 99 254:7 / / ro - ext4 /dev/block/dm-7 ro"
    private val apexMount = "9 1 0:23 / /apex rw - tmpfs tmpfs rw"
    private val artTable = listOf(visibleRoot, apexMount, activeArt, versionArt, dataMount, childArt)

    private fun artScan(lines: List<String>, known: Boolean = false): CollectorResult {
        val result = MountCollector(
            mountInfoReader = { lines }, filesystemsReader = { emptyList() },
            deviceModel = { "test" }, stDevPaths = emptyList(),
            pathEntries = if (known) listOf(module) else emptyList(),
            statfsSampler = { error("ART verification requires no extra filesystem sampling") },
        ).collect(input)
        val partial = lines.any { MountInfoParser.parseLine(it) == null }
        assertEquals(if (partial) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK, result.status)
        return result
    }

    @Test fun artOverrideReusesKnownEvidenceAndRedactsUnknownModules() {
        val known = artScan(artTable, known = true)
        val original = artScan(listOf(childArt), known = true)
        assertEquals(original.findings, known.findings)
        assertEquals("mount.art_compiler.example", known.meta["root.0"])
        assertEquals(null, original.meta["root.0"])
        val otherAbi = childArt.replaceFirst("30 ", "31 ").replace("64", "32")
        val mixed = artScan(listOf(otherAbi.replaceFirst("31 10", "31 9")) + artTable, known = true)
        assertEquals(known.findings, mixed.findings)
        assertEquals(known.meta["root.0"], mixed.meta["root.0"])
        val result = artScan(artTable.reversed() + otherAbi)
        val hit = result.findings.single()
        assertEquals("mount.art_data_override", hit.ruleId)
        assertEquals(hit.ruleId, result.meta["root.0"])
        assertEquals(Confidence.C, hit.confidence)
        assertEquals(FindingCategory.ROOT_USERSPACE, hit.category)
        assertEquals(null, hit.framework)
        assertEquals(setOf("mountPoint", "evidence"), hit.raw.keys)
        assertTrue(listOf("example", "/adb/", "dm-1", "254:1").none { hit.toString().contains(it) })
        assertEquals(1, artScan(artTable + otherAbi, known = true).findings.size)
    }

    @Test fun artOverrideRequiresUniqueCoherentTopology() {
        val prefix = artTable.dropLast(1)
        val wrong = listOf(
            prefix, artTable - activeArt, artTable - dataMount, artTable - versionArt,
            artTable + "bad row", artTable + childArt.replaceFirst("30 ", "31 "),
            artTable + dataMount.replaceFirst("20 ", "21 "), artTable + activeArt.replaceFirst("10 ", "15 "),
            artTable + versionArt.replaceFirst("11 ", "12 ").replace("360527560", "23"),
            artTable + childArt.replaceFirst("30 10", "33 11").replace("art/bin", "art@360527560/bin"),
            artTable + "30 1 0:11 / /other ro - ext4 /dev/other ro",
            artTable + "44 10 0:11 / /apex/com.android.art/bin ro - ext4 /dev/other ro",
            artTable - versionArt + versionArt.replace("dm-17", "dm-18"),
            artTable - versionArt + versionArt.replace(" ro,", " rw,"),
            artTable - dataMount + dataMount.replace("/ /data", "/user /data"),
        ) + listOf(
            childArt.replaceFirst("30 10", "30 9"), childArt.replace("254:1", "254:2"),
            childArt.replace("dm-1", "dm-2"), childArt.replace("f2fs", "ext4"),
            childArt.replace("/adb/modules/example", "/apex/active"),
            childArt.replace("/adb/modules/example", "/data/adb/modules/example"),
            childArt.replaceFirst("64", "32"), childArt.replace("example", "../example"),
            childArt.replace("254:1", "254:1:2"), childArt.replace("254:1", "253:1048577"),
        ).map { prefix + it }
        for (rows in wrong) {
            val result = artScan(rows)
            assertTrue(result.findings.isEmpty(), rows.toString())
            assertTrue(artScan(rows, known = true).meta.keys.none { it.startsWith("root.") }, rows.toString())
        }
        assertEquals(1, artScan(artTable + "bad row", known = true).findings.size)
    }

    @Test fun artRejectsAmbiguousAncestryAndConflictingAccessModes() {
        fun replaceRow(row: String, from: String, to: String) =
            artTable - row + row.replaceFirst(from, to)
        val invalid = listOf(
            artTable - visibleRoot, artTable - apexMount,
            artTable + apexMount.replaceFirst("9 1 ", "41 9 "),
            artTable + visibleRoot.replaceFirst("1 99 ", "42 1 "),
            replaceRow(apexMount, "9 1 ", "9 30 "),
            replaceRow(visibleRoot, "1 99 ", "1 20 "),
            replaceRow(dataMount, "20 1 ", "20 9 "),
            artTable.map { it.replace(" 9 254:17 ", " 30 254:17 ") },
            replaceRow(activeArt, "ro,nodev", "ro,rw,nodev"),
            replaceRow(versionArt, "ro,nodev", "rw,nodev,ro"),
        )
        val original = artScan(listOf(childArt), known = true).findings
        for (rows in invalid) {
            assertTrue(artScan(rows).findings.isEmpty(), rows.toString())
            val known = artScan(rows, known = true)
            assertEquals(original, known.findings)
            assertEquals(null, known.meta["root.0"], rows.toString())
        }
        val selfParent = replaceRow(visibleRoot, "1 99 ", "1 1 ")
        assertEquals("mount.art_data_override", artScan(selfParent).meta["root.0"])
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
    fun c2_mountCountBoundaryAndIndependentFindingsOnPartialReads() {
        val minimum = 260
        val baseline = SignatureEntries.DeviceBaselineEntry("fixture", minimum)
        val rows = List(minimum + 1) { i -> "${i + 10} 1 8:1 / /fixture/$i ro - ext4 fixture ro" }
        fun collect(read: () -> List<String>) = MountCollector(
            mountInfoReader = read, filesystemsReader = { emptyList() }, stDevPaths = emptyList(),
            deviceModel = { baseline.model }, baselineLookup = { baseline },
            mountChecks = SignatureEntries.MountChecks(devpts = true),
        ).collect(input)
        for (size in listOf(169, minimum - 1, minimum, minimum + 1)) {
            val result = collect { rows.take(size) }
            assertEquals(CollectorResult.Status.OK, result.status)
            assertEquals(size.toString(), result.meta["mounts"])
            val hits = result.findings.filter { it.ruleId == "mount.too_clean" }
            assertEquals(if (size < minimum) 1 else 0, hits.size)
        }
        for (result in listOf(collect { emptyList() }, collect { throw java.io.IOException() })) {
            assertEquals(CollectorResult.Status.BLOCKED, result.status)
            assertTrue(result.findings.none { it.ruleId == "mount.too_clean" })
        }
        // A partial parse must not discard a separate, directly observed mount.
        val independent = "400 1 8:1 / /fixture/module ro - tmpfs magisk ro"
        for (valid in listOf(minimum - 1, 169, 1)) {
            val result = collect { rows.take(valid - 1) + independent + List(minimum - valid) { "invalid" } }
            assertEquals(valid.toString(), result.meta["mounts"])
            assertEquals(1, result.findings.count { it.ruleId == "mount.source_magisk" })
            assertTrue(result.findings.none { it.ruleId == "mount.too_clean" })
            assertEquals(CollectorResult.Status.DEGRADED, result.status)
        }
    }

    @Test fun c2_incompleteMountCountsCannotTriggerEvenWithoutViewChecks() {
        val baseline = SignatureEntries.DeviceBaselineEntry("fixture", 260)
        fun collect(rows: List<String>, filesystems: List<String> = emptyList()): CollectorResult {
            var reads = 0
            val result = MountCollector(
                mountInfoReader = { reads++; rows }, filesystemsReader = { filesystems },
                deviceModel = { baseline.model }, baselineLookup = { baseline }, stDevPaths = emptyList(),
            ).collect(input)
            assertEquals(1, reads)
            assertTrue(result.findings.none { it.ruleId == "mount.too_clean" })
            return result
        }
        for (rows in listOf(emptyList(), List(260) { "invalid" })) {
            assertEquals(CollectorResult.Status.BLOCKED, collect(rows).status)
        }
        val partial = collect(plainMount + "bad row")
        assertEquals(CollectorResult.Status.DEGRADED, partial.status)
        assertTrue(partial.findings.isEmpty())
        val independent = collect(listOf("invalid"), listOf("nodev\tsusfs"))
        assertEquals(CollectorResult.Status.DEGRADED, independent.status)
        assertEquals("fs.susfs", independent.findings.single().ruleId)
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
