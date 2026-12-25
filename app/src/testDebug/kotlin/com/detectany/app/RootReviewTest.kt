package com.detectany.app

import com.detectany.app.ui.evidenceGroups
import com.detectany.app.ui.evidenceTitle
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import org.junit.Assert.*
import org.junit.Test

class RootReviewTest {
    private val input = ScanInput(ScanTier.L2, 24, 35, null, null)
    private val version = ReviewVersion(input.tier, 26, 4)

    @Test fun replayPreservesOriginalIndexesWithoutCallingCollectorsAgain() {
        val c2 = CollectorId.C2_MOUNT
        val count = Finding("mount.too_clean", c2, Confidence.B, Finding.Category.ANTI_DETECT_PRESENT, null, "")
        val pair = Finding("mount.native_pair", c2, Confidence.C, Finding.Category.ROOT_USERSPACE, "fixture", "",
            mapOf("source" to "fixture", "fstype" to "tmpfs", "mountPoint" to "/fixture"))
        val runner = Finding("automation.instrumented", CollectorId.C11_BEHAVIORAL, Confidence.B,
            Finding.Category.AUTOMATION, "instrumentation", "")
        val property = Finding("prop.zygisk_denylists", CollectorId.C3_PROPERTY, Confidence.B,
            Finding.Category.ROOT_USERSPACE, "zygisknext", "", mapOf("key" to "ro.zygisk.denylists"))
        val claim = Finding("attest.software_root_hardware_claim", CollectorId.C13_ATTESTATION,
            Confidence.C, Finding.Category.ATTESTATION_SPOOF, null, "")
        val rows = listOf(
            CollectorResult(c2, CollectorResult.Status.OK, listOf(count, pair), mapOf("root.1" to pair.ruleId)),
            CollectorResult(runner.collector, CollectorResult.Status.OK, listOf(runner)),
            CollectorResult(property.collector, CollectorResult.Status.OK, listOf(property),
                mapOf("root.0" to property.ruleId)),
            CollectorResult(claim.collector, CollectorResult.Status.DEGRADED, listOf(claim)),
        )
        val reads = java.util.concurrent.atomic.AtomicInteger()
        val collectors = rows.map { row -> object : Collector {
            override val id = row.collector
            override fun collect(input: ScanInput) = row.also { reads.incrementAndGet() }
        } }
        val engine = DetectionEngine(collectors, RulesEngine(BundledRuleSet.ruleSet))
        val deep = input.copy(tier = ScanTier.L3)
        val original = try { engine.scan(deep, deep.tier) } finally { engine.shutdown() }
        val before = ReportExporter.export(original, nowMs = 1)
        val replay = replayRootEvidence(original, deep)
        assertEquals(listOf(0, 1, 1, 2, 4), replay.map { it.removed })
        assertEquals(listOf(2, 2, 2, 2, 1), replay.map { it.references })
        assertEquals(listOf(true, true, true, false, false), replay.map { it.conclusive })
        assertTrue(replay.all { it.hidden == 0 })
        assertEquals(4, reads.get())
        assertEquals(before, ReportExporter.export(original, nowMs = 1))
        assertEquals(listOf(1, 3), ReportPresenter.present(original).rootCorrelation?.evidenceIndices)
        assertThrows(IllegalArgumentException::class.java) { replayRootEvidence(original, input) }
        val stale = original.copy(verdict = original.verdict.copy(riskScore = 0))
        assertThrows(IllegalStateException::class.java) { replayRootEvidence(stale, deep) }
    }

    private fun partitionReport(
        rows: List<String>, actual: Long = 0x794c7630, registered: Boolean = false,
    ): DetectionEngine.ScanReport {
        val mounts = MountCollector(
            mountInfoReader = { rows }, deviceModel = { "fixture" }, stDevPaths = emptyList(),
            filesystemsReader = { if (registered) listOf("nodev\tsusfs") else emptyList() },
            overlaySources = BundledSignatureDb.db.overlaySources,
            statfsSampler = { longArrayOf(0, 0, actual, 4096, 1) },
        )
        val engine = DetectionEngine(listOf(mounts), RulesEngine(BundledRuleSet.ruleSet))
        return try { engine.scan(input) } finally { engine.shutdown() }
    }

    private val rootRow = "1 0 0:1 / / ro - rootfs rootfs ro"
    private val baseRow = "30 1 1:2 / /vendor ro - ext4 disk ro"
    private val topRow = "2 30 0:3 / /vendor ro - overlay overlay ro,lowerdir=/vendor"

    @Test fun partitionRulesRetainIndependentRegistrationAndRealTopMismatch() {
        val rows = listOf(rootRow, baseRow, topRow)
        val rules = RulesEngine(BundledRuleSet.ruleSet)
        val clean = partitionReport(rows)
        assertEquals(4, clean.verdict.riskScore)
        assertFalse("susfs" in clean.verdict.frameworkScores)
        assertTrue(rules.evaluate(clean.findings).none { it.rule.id == "rule.susfs" })
        for (registered in listOf(false, true)) {
            for (mismatch in listOf(false, true)) {
                if (!registered && !mismatch) continue
                val scan = partitionReport(rows, if (mismatch) 0xef53 else 0x794c7630, registered)
                val hit = rules.evaluate(scan.findings).single { it.rule.id == "rule.susfs" }
                assertEquals(registered, "fs.susfs" in hit.matchedFindingRuleIds)
                assertEquals(if (mismatch) 1 else 0, hit.matchedFindingRuleIds.count { it.startsWith("mount.fstype_cross.") })
                assertEquals(if (registered) 31 else 16, scan.verdict.frameworkScores["susfs"])
            }
        }
    }

    @Test fun partitionScoresUseOnlyVisibleConflictsAndExactModulePaths() {
        val near = topRow.replace("=/vendor", "=/data/adb_backup")
        val module = topRow.replace("=/vendor", "=/data/adb/modules/demo")
        val branches = listOf(
            listOf(baseRow), listOf(topRow.replace("2 30 ", "2 1 ")),
            listOf(near.replace("2 30 ", "2 1 ")), listOf(baseRow, topRow),
            listOf(baseRow, near), listOf(baseRow, module), listOf(baseRow),
        )
        val reports = branches.mapIndexed { index, branch ->
            val rows = listOf(rootRow) + branch
            val actual = if (index == 0) 0xef53L else 0x794c7630L
            val scan = partitionReport(rows, actual)
            assertEquals(scan.verdict, partitionReport(rows.reversed(), actual).verdict)
            scan
        }
        assertEquals(listOf(0, 4, 4, 4, 4, 6, 14), reports.map { it.verdict.riskScore })
        assertTrue(reports.none { it.verdict.conclusive })
        reports.forEachIndexed { index, report ->
            val model = ReportPresenter.present(report)
            val out = ReportExporter.readRedacted(ReportExporter.export(report, nowMs = 42))
            assertEquals(report.coverage.state.name, out.coverage?.state)
            assertEquals(report.verdict.frameworkScores, out.frameworkScores)
            assertEquals(report.verdict.evidenceVector, out.evidenceVector)
            assertEquals(report.findings.map { it.confidence.name }, out.findings.map { it.confidence })
            assertEquals(model.riskTypes, out.riskTypes)
            assertNull(model.rootCorrelation)
            if (index == 0) assertTrue(model.riskTypes.isEmpty()) else {
                assertEquals(if (index == 6) "R101" else "R104", model.riskTypes.single().code)
                assertEquals(listOf(0), model.riskTypes.single().evidenceIndices)
                assertEquals(index == 5, "upperdir" in report.findings.single().raw)
            }
        }
    }

    private fun replayOverlays(vararg lines: String): DetectionEngine.ScanReport {
        var reads = 0
        val mounts = MountCollector(
            mountInfoReader = { reads++; lines.toList() },
            filesystemsReader = { emptyList() }, deviceModel = { "fixture" }, stDevPaths = emptyList(),
            overlaySources = BundledSignatureDb.db.overlaySources,
            statfsSampler = { longArrayOf(0, 0, 0x794c7630, 4096, 1) },
        )
        val engine = DetectionEngine(listOf(mounts), RulesEngine(BundledRuleSet.ruleSet))
        val report = try { engine.scan(input) } finally { engine.shutdown() }
        assertEquals(1, reads)
        assertEquals(CollectorResult.Status.OK, report.collectorResults.single().status)
        assertEquals(lines.size, report.findings.count { it.ruleId.startsWith("mount.overlay.") })
        val model = ReportPresenter.present(report)
        val exported = ReportExporter.readRedacted(ReportExporter.export(report))
        assertEquals(model.findings.map { it.framework }, exported.findings.map { it.framework })
        assertEquals(model.findings.map { it.ruleId }, exported.findings.map { it.ruleId })
        assertEquals(report.verdict.frameworkScores, model.frameworkScores)
        assertEquals(model.frameworkScores, exported.frameworkScores)
        assertEquals(report.verdict.conclusive, exported.conclusive)
        assertEquals(report.verdict.riskScore, exported.riskScore)
        assertTrue(model.rootCorrelation?.kernel.isNullOrEmpty())
        assertTrue(model.rootCorrelation?.concealment.isNullOrEmpty())
        return report
    }

    @Test fun systemlessKeepsOriginalReferencesAfterReordering() {
        val first = "1 0 1:1 / / ro - ext4 root ro"
        val named = "3 1 0:4 / /system/etc ro - overlay APatch ro,lowerdir=/data/adb/metamodule/mnt/a/system/etc:/system/etc"
        val extra = "4 1 0:5 / /mnt/extra ro - overlay overlay ro,lowerdir=/mnt/extra"
        for (rows in listOf(listOf(first, named, extra), listOf(extra, named, first))) {
            val review = SystemlessReview(SlmMode.OVERLAY, { rows }, { version }, { SLM_BASE })
            val round = review.run { read -> partitionReport(read()) }
            val scan = requireNotNull(round.report)
            val before = ReportPresenter.present(scan)
            val hits = RulesEngine(BundledRuleSet.ruleSet).evaluate(scan.findings)
            val index = before.rootCorrelation!!.evidenceIndices.single()
            assertEquals("APatch", scan.findings[index].raw["source"])
            assertEquals(SlmLink.OVERLAP, round.evaluate()[1].link)
            val export = ReportExporter.export(scan, nowMs = 42)
            assertEquals(SlmLink.OVERLAP, round.evaluate(revision = 2)[1].link)
            assertEquals(export, ReportExporter.export(scan, nowMs = 42))
            assertEquals(index, ReportPresenter.present(scan).rootCorrelation!!.evidenceIndices.single())
            assertEquals(before, ReportPresenter.present(scan))
            assertEquals(hits, RulesEngine(BundledRuleSet.ruleSet).evaluate(scan.findings))
        }
    }

    @Test fun overlaySourceAndFileProviderHaveSeparateEvidence() {
        val target = "20 1 0:40 / /system/etc ro - overlay APatch ro,lowerdir=/mnt/example/system/etc"
        val scan = replayOverlays(target)
        val model = ReportPresenter.present(scan)
        assertEquals("APatch mount source", model.findings.single().evidenceTitle())
        assertTrue(model.evidenceGroups().single().desc.contains("unconfirmed"))
        assertEquals(listOf(0), model.rootCorrelation?.evidenceIndices)
        val renamed = replayOverlays(target.replace("example", "example-magisk"))
        assertEquals(scan.findings, renamed.findings)
        assertEquals(scan.verdict, renamed.verdict)
        assertFalse(ReportExporter.export(renamed).contains("example-magisk"))
        for (source in listOf("KSU", "APatch2", "overlay")) {
            val near = replayOverlays(target.replace("APatch", source))
            assertNull(ReportPresenter.present(near).rootCorrelation)
            assertFalse(near.verdict.frameworkScores.containsKey("apatch"))
        }
    }

    @Test fun mountReplayKeepsUnrelatedAlertsAndRequiresAnUnambiguousPair() {
        val module = Finding("path.hybridmount.module_dir", CollectorId.C1_PATH, Confidence.C,
            Finding.Category.ROOT_KERNEL, "hybridmount", "", mapOf("path" to "/sys/module/hybridmount"))
        val art = Finding("mount.art_compiler.example", CollectorId.C2_MOUNT, Confidence.C,
            Finding.Category.HOOK, "example", "", mapOf("mountPoint" to "/apex/com.android.art/bin/dex2oat64",
                "evidence" to "module_art_compiler", "pathSignature" to "path.example"))
        val target = "20 1 0:40 / /system/etc ro - overlay APatch ro,lowerdir=/mnt/example/system/etc"
        val unrelated = "21 1 0:41 / /mnt/shared ro - overlay overlay ro,lowerdir=/mnt/example"
        fun profile(vararg lines: String): DetectionEngine.ScanReport {
            val mounts = replayOverlays(*lines).collectorResults.single()
            val rows = listOf(
                CollectorResult(module.collector, CollectorResult.Status.OK, listOf(module),
                    PathCoverage(1, 1, 0, 0).toMeta() + ("root.0" to module.ruleId)),
                mounts.copy(findings = mounts.findings + art,
                    meta = mounts.meta + ("root.${mounts.findings.size}" to art.ruleId)),
            )
            val engine = DetectionEngine(rows.map { row -> object : Collector {
                override val id = row.collector
                override fun collect(input: ScanInput) = row
            } }, RulesEngine(BundledRuleSet.ruleSet))
            return try { engine.scan(input) } finally { engine.shutdown() }
        }
        val original = profile(target, unrelated)
        val baseline = ReportExporter.export(original, nowMs = 1)
        val variants = replayRootEvidence(original, input, mountReplay = true).filter { it.projection.independent }
        assertEquals(8, variants.map { it.projection.drop }.distinct().size)
        assertEquals(listOf(3, 2, 1, 2, 1, 1, 0, 0), variants.map { it.references })
        assertTrue(variants.all { !it.conclusive && it.hidden == 0 && it.removed == it.projection.drop.size })
        assertEquals(replayOverlays(unrelated).verdict.riskScore, variants.last().score)
        assertEquals(baseline, ReportExporter.export(original, nowMs = 1))
        for (other in listOf(profile(unrelated, target), profile(target.replace("example", "example-magisk"), unrelated))) {
            assertEquals(variants, replayRootEvidence(other, input, mountReplay = true).filter { it.projection.independent })
        }
        val repeated = profile(target, target, unrelated)
        assertEquals(original.verdict, repeated.verdict)
        for (other in listOf(repeated, profile(target.replace("APatch", "KSU"), unrelated),
            profile(target.replace("APatch", "overlay"), unrelated))) {
            val root = requireNotNull(ReportPresenter.present(other).rootCorrelation)
            assertTrue(root.mount.isEmpty() && root.concealment.isEmpty())
            assertTrue(other.findings.any { it.ruleId == art.ruleId })
            assertThrows(IllegalArgumentException::class.java) { replayRootEvidence(other, input, mountReplay = true) }
        }
    }

    @Test fun genericModuleLocationsKeepTheAlertWithoutAttributingKernelSU() {
        // APR-FR-005. Vary only the mount point. Neither read-only layer proves a host.
        val first = "20 1 0:40 / /system/etc ro - overlay overlay ro,lowerdir=/data/adb/modules/example/etc"
        val plain = "21 1 0:41 / /mnt/shared ro - overlay overlay ro,lowerdir=/data/adb/modules/example/etc"
        val shared = plain.replace("/mnt/shared", "/data/adb/modules")
        val baseline = replayOverlays(first, plain)
        assertFalse(baseline.verdict.conclusive)
        assertEquals(10, baseline.verdict.riskScore)
        assertNull(ReportPresenter.present(baseline).rootCorrelation)
        for (point in listOf(shared, shared.replace("/modules ro", "/modules_aux ro"))) {
            val pair = replayOverlays(first, point)
            val reversed = replayOverlays(point, first)
            assertEquals(pair.verdict.frameworkScores, reversed.verdict.frameworkScores)
            assertEquals(pair.verdict.riskScore, reversed.verdict.riskScore)
            assertEquals(pair.verdict.conclusive, reversed.verdict.conclusive)
            for (scan in listOf(pair, reversed)) {
                assertNull(ReportPresenter.present(scan).rootCorrelation)
                assertTrue(scan.findings.none { "source" in it.raw })
                assertTrue(scan.findings.all { it.framework == null && it.confidence == Confidence.B })
                assertEquals(50, scan.verdict.riskScore)
                assertTrue(scan.verdict.conclusive)
                assertEquals(mapOf("ROOT_USERSPACE" to 15, "OVERLAY_MOUNT" to 15), scan.verdict.frameworkScores)
                val ui = ReportPresenter.present(scan)
                assertEquals("R104", ui.riskTypes.single().code)
                assertEquals(listOf(0, 1), ui.riskTypes.single().evidenceIndices)
                assertTrue(ui.findings.all { it.evidenceTitle() == "Overlay mount" })
                assertFalse(ReportExporter.export(scan).contains("ksu", ignoreCase = true))
            }
        }
        for ((source, expected) in listOf("APatch" to "apatch", "magisk" to "magisk")) {
            val named = replayOverlays(shared.replace("overlay overlay", "overlay $source"))
            assertEquals(expected, named.findings.first { it.ruleId.startsWith("mount.overlay.") }.framework)
        }
    }

    private val directory = StatOutcome.Ok(7, 42, 0x41ed, 0, 0, 21, 0)
    private fun executor(read: () -> StatOutcome) = TriplePathExecutor(object : SyscallBackend {
        override fun statSvc(path: String) = read()
        override fun statLibc(path: String) = directory.copy(ino = 87)
    }) { directory.copy(size = 23) }

    @Test fun isolatedBeforeProductionDiffAndCoverage() {
        val real = moduleFixture.copy(id = "path.example", path = "/sys/module/example")
        val engine = DetectionEngine(listOf(PathProbeCollector(listOf(real), executor { directory })),
            RulesEngine(BundledRuleSet.ruleSet))
        fun scan() = engine.scan(input).let { report ->
            report.copy(elapsedMs = 0, collectorResults = report.collectorResults.map {
                it.copy(meta = it.meta - "elapsedMs")
            })
        }
        val original = scan()
        assertEquals(listOf(Confidence.A, Confidence.B, Confidence.C), original.findings.map { it.confidence })
        val (report, snapshot) = RootReview { error("unexpected read") }.run(version, { version }, {
            observeDirectory(input, listOf(moduleFixture), executor { directory })
        }, scan = ::scan)!!
        assertEquals(DirectoryObservation(Visibility.DIRECTORY, true, true), snapshot.directory)
        assertEquals(original.collectorResults, report.collectorResults)
        engine.shutdown()
        assertEquals(original.coverage.planValid, report.coverage.planValid)
        assertEquals(original.coverage.collectors, report.coverage.collectors)
        assertEquals(original.coverage.state, report.coverage.state)
        assertEquals(original.verdict, report.verdict)
        assertEquals(ReportPresenter.present(original).rootCorrelation, ReportPresenter.present(report).rootCorrelation)
        assertEquals(ReportExporter.export(original, nowMs = 1), ReportExporter.export(report, nowMs = 1))
        assertFalse(ReportExporter.export(report).contains(moduleFixture.id))
    }

    @Test fun onlyUniqueDirectoryEligible() {
        var calls = 0
        fun observe(stat: StatOutcome, tier: ScanTier = ScanTier.L2, count: Int = 1) =
            observeDirectory(input.copy(tier = tier), List(count) { moduleFixture }, executor { calls++; stat }).state
        assertEquals(Visibility.OFF, observe(directory, ScanTier.L1))
        assertEquals(Visibility.OFF, observe(directory, count = 0))
        assertEquals(Visibility.DUPLICATE, observe(directory, count = 2))
        assertEquals(0, calls)
        assertEquals(Visibility.DIRECTORY, observe(directory, ScanTier.L3))
        assertEquals(1, calls)
        assertEquals(Visibility.OTHER, observe(directory.copy(mode = 0x8000)))
        assertEquals(Visibility.ABSENT, observe(StatOutcome.Errno(2)))
        assertEquals(Visibility.DENIED, observe(StatOutcome.Errno(13)))
        assertEquals(Visibility.FAILED, observe(StatOutcome.Errno(5)))
    }

    @Test fun frozenInputsNeverCrossRounds() {
        val start = CountDownLatch(2)
        val rounds = (1..2).map { n -> CompletableFuture.supplyAsync {
            val source = mutableListOf("first$n")
            var reads = 0
            val capture = RootReview { reads++; source }
            val config = version.copy(db = n.toLong())
            val result = capture.run(config, { config }, { DirectoryObservation(Visibility.DENIED) }) {
                capture.readMounts()
                start.countDown()
                assertTrue(start.await(5, java.util.concurrent.TimeUnit.SECONDS))
                source.clear()
                capture.readMounts()
                "report"
            }!!
            assertEquals(false, result.second.stable)
            assertEquals(listOf("first$n"), result.second.lines)
            assertEquals(2, reads)
            result.second.version
        } }
        assertEquals(listOf(1L, 2L), rounds.map { it.get().db })
    }

    @Test fun pairedLayoutReplaysDoNotReadAgain() {
        var calls = 0
        val source = mutableListOf("2 1 0:1 / /sbin rw - tmpfs APatch rw",
            "3 2 0:2 / /sbin/pts rw - devpts APatch rw")
        val capture = RootReview { calls++; source }
        val context = version.copy(db = com.detectany.data.signature.BundledSignatureDb.db.version)
        val snapshot = capture.run(context, { context }, { DirectoryObservation(Visibility.OFF) }) {
            capture.readMounts()
        }!!.second
        source.clear()
        assertEquals(Layout.ALTERNATE, snapshot.layout(true))
        assertEquals(Layout.ABSENT, snapshot.layout(false))
        assertEquals(Layout.ABSENT, snapshot.layout(false))
        assertEquals(Layout.ALTERNATE, snapshot.layout(true))
        assertEquals(1, calls)
        val db = com.detectany.data.signature.BundledSignatureDb.db
        val alt = requireNotNull(db.mountPair).copy(parentPoint = "/sbin", childPoint = "/sbin/pts")
        val active = db.copy(version = db.version + 1,
            mountPairAlternates = com.detectany.data.signature.SignatureDb.AlternateLayouts(listOf(alt)))
        val updated = snapshot.copy(version = context.copy(db = active.version))
        assertEquals(Layout.ALTERNATE, updated.layout(true, active))
        val cleared = db.copy(version = active.version + 1)
        assertEquals(Layout.ABSENT, updated.copy(version = context.copy(db = cleared.version)).layout(true, cleared))
        assertEquals(Layout.UNKNOWN, snapshot.copy(lines = null).layout(true))
        assertEquals(Layout.UNKNOWN, snapshot.copy(version = context.copy(db = -1)).layout(true))
        assertEquals(Layout.UNKNOWN, snapshot.copy(lines = listOf("malformed")).layout(true))
    }

    @Test fun timeoutCancellationAndVersionChange() {
        val gate = CountDownLatch(1)
        val capture = RootReview { listOf("late") }
        val result = capture.run(version, { version }, {
            gate.await()
            DirectoryObservation(Visibility.DIRECTORY)
        }, timeoutMs = 0) { "baseline" }!!
        gate.countDown()
        capture.readMounts()
        assertNull(result.second.lines)
        assertEquals("baseline", result.first)
        assertEquals(Visibility.TIMEOUT, result.second.directory.state)
        val off = { DirectoryObservation(Visibility.OFF) }
        assertNull(RootReview { emptyList() }.run<String>(version, { version }, off) { null })
        assertNull(RootReview { emptyList() }.run(version, { version.copy(db = 27) }, off) { "report" })
    }
}
