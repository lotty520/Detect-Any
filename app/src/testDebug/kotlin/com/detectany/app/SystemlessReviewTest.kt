package com.detectany.app

import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class SystemlessReviewTest {
    private val root = "1 0 1:1 / / ro - ext4 disk ro"
    private val system = "2 1 1:2 / /system ro - ext4 system ro"
    private val version = ReviewVersion(ScanTier.L2, 26, 4)

    private fun scan(read: () -> List<String>, tier: ScanTier = ScanTier.L2, timeout: Long = 10000,
                     magic: Long = 0x794c7630): DetectionEngine.ScanReport {
        val mounts = MountCollector(mountInfoReader = read, filesystemsReader = { emptyList() },
            stDevPaths = emptyList(), deviceModel = { "test" }, overlaySources = BundledSignatureDb.db.overlaySources,
            statfsSampler = { path ->
                val actual = when (path) {
                    "/" -> 0xef53L
                    "/data" -> 0xf2f52010L
                    else -> magic
                }
                longArrayOf(0, 0, actual, 4096, 1)
            })
        val engine = DetectionEngine(listOf(mounts), RulesEngine(BundledRuleSet.ruleSet), collectorTimeoutMs = timeout)
        return try { engine.scan(ScanInput(tier, 35, 35, null, null), tier) } finally { engine.shutdown() }
    }

    private fun round(rows: List<String>, mode: SlmMode = SlmMode.BOTH, build: String = SLM_BASE) =
        SystemlessReview(mode, { rows }, { version }, { build }).run { scan(it) }

    @Test fun windowBoundToOneReportAndBuild() {
        var reads = 0
        var current = version
        var build = SLM_BASE
        fun review(mode: SlmMode = SlmMode.BOTH) =
            SystemlessReview(mode, { reads++; listOf(root) }, { current }, { build })
        assertEquals(SlmReason.OFF, review(SlmMode.OFF).run { scan(it) }.failure)
        current = version.copy(tier = ScanTier.L1)
        assertEquals(SlmReason.OFF, review().run { scan(it, ScanTier.L1) }.failure)
        assertEquals(1, reads)
        current = version
        val once = review()
        val result = once.run { scan(it) }
        assertTrue(result.baseline)
        assertEquals(1, result.reads)
        assertNull(result.stable)
        assertThrows(IllegalStateException::class.java) { once.run { scan(it) } }
        assertEquals(2, reads)
        assertEquals(SlmReason.VERSION, review().run { scan(it).also { current = version.copy(db = 27) } }.failure)
        current = version
        assertEquals(SlmReason.VERSION, review().run { scan(it).also { build = "changed" } }.failure)
        assertEquals(SlmReason.CANCELLED, review().run { null }.failure)
        assertEquals(SlmReason.UNAVAILABLE, review().run { scan(it).copy(collectorResults = emptyList()) }.failure)
        assertEquals(SlmReason.UNAVAILABLE, round(emptyList()).failure)
        assertEquals(SlmReason.MALFORMED, round(listOf(root, "invalid")).failure)
        val batch = (1..8).map { i -> CompletableFuture.supplyAsync {
            round(listOf(root.replace("disk", "disk$i"))).table!!.at("/").single().source
        } }
        assertEquals((1..8).map { "disk$it" }, batch.map { it.get(5, TimeUnit.SECONDS) })
    }

    @Test fun conflictingReadsCancelledAndLateWorkDoNotLeak() {
        var count = 0
        val capture = SystemlessReview(SlmMode.OVERLAY, {
            if (++count == 1) listOf(root) else listOf(root, system)
        }, { version }, { SLM_BASE })
        val changed = capture.run { scan(it).also { _ -> it() } }
        assertEquals(SlmReason.CHANGED, changed.failure)
        assertEquals(SlmReason.CHANGED, changed.evaluate(revision = 2)[1].reason)
        assertNotNull(changed.report)
        assertEquals(2, changed.reads)
        val gate = CountDownLatch(1)
        val late = SystemlessReview(SlmMode.OVERLAY, {
            gate.await(1, TimeUnit.SECONDS)
            listOf(root)
        }, { version }, { SLM_BASE }).run { scan(it, timeout = 5) }
        gate.countDown()
        assertEquals(SlmReason.UNAVAILABLE, late.failure)
        assertNull(late.table)
        assertEquals(SlmReason.UNAVAILABLE, late.evaluate(revision = 2)[1].reason)
        assertNull(round(listOf(root)).failure)
    }

    @Test fun boundedTableAndAncestorValidation() {
        fun check(reason: SlmReason?, vararg lines: String) =
            assertEquals(reason, MountIndex.parse(lines.toList()).visibility("/system"))
        for (id in listOf(0, 1, 88)) check(null, system, root.replace("1 0 ", "1 $id "))
        check(SlmReason.AMBIGUOUS, root, system, system)
        check(SlmReason.AMBIGUOUS, root, system.replace("2 1 ", "2 9 "))
        check(SlmReason.AMBIGUOUS, root, system.replace("2 1 ", "2 3 "), system.replace("2 1 ", "3 2 "))
        check(SlmReason.MALFORMED, root, system.replace("/system", "/sys\\999tem"))
        check(SlmReason.ABSENT, root)
        check(null, root, system.padEnd(MountIndex.WIDTH, 'x'))
        check(SlmReason.LIMIT, root, system.padEnd(MountIndex.WIDTH + 1, 'x'))
        val rows = listOf(root) + (2..MountIndex.ROWS).map { "$it 1 1:1 / /v$it ro - ext4 dev ro" }
        assertNull(MountIndex.parse(rows).failure)
        assertEquals(SlmReason.LIMIT, MountIndex.parse(rows + system).failure)
        val full = rows.take(128).map { it.padEnd(MountIndex.WIDTH, 'x') }
        assertNull(MountIndex.parse(full).failure)
        assertEquals(SlmReason.LIMIT, MountIndex.parse(full + root).failure)
    }

    private val base = "/data/adb/metamodule/mnt"
    private fun layer(point: String = "/system/etc", source: String = "overlay",
                      lower: String = "$base/alpha$point:$point", parent: Int = 1) =
        "7 $parent 0:7 / $point ro - overlay $source ro,lowerdir=$lower"
    private fun local(row: String) = round(listOf(root, row)).evaluate()[1]

    @Test fun onlyOneNewLinkRegardlessOfModulesAndHistory() {
        for (prefix in listOf(base, "/data/adb/modules/meta-overlayfs/mnt")) {
            for (p in listOf("/system", "/system/etc")) {
                for (modules in listOf(listOf("alpha"), listOf("renamed", "two"))) {
                    val lower = (modules.map { "$prefix/$it$p" } + p).joinToString(":")
                    val rows = listOf(root, layer(p, "KSU", lower))
                    val result = round(rows, SlmMode.OVERLAY)
                    val hit = result.evaluate().single { it.state == SlmState.HIT }
                    assertEquals(p, hit.target.path)
                    assertEquals(SlmLink.NEW, hit.link)
                    assertEquals(Confidence.B, result.report!!.findings.single().confidence)
                    assertEquals(SlmLink.UNKNOWN, round(rows, build = "old").evaluate()[hit.target.ordinal].link)
                    assertEquals(result.evaluate(), result.evaluate())
                }
            }
        }
    }

    @Test fun nearMatchesAndUncertainRows() {
        val path = "$base/one/system/etc"
        for (s in listOf("/product/pangu/system/etc:/system/etc", "/mnt/scratch/system/etc:/system/etc",
            "$base-extra/one/system/etc:/system/etc", "$base/one/system/etc2:/system/etc",
            "/system/etc:$path", "$path:/system/other", "/data/adb/modules/one/system/etc:/system/etc")) {
            assertEquals(s, SlmState.MISS, local(layer(lower = s)).state)
        }
        for (s in listOf("$path::/system/etc", "$path:$path:/system/etc", "$base/../system/etc:/system/etc",
            "$path:/system/etc,lowerdir=/other", "$path:/system/etc,rw", "$path:/system/etc\\",
            "$path\\072/system/etc", "$path\\134:/system/etc", "$path\\:/system/etc", "$path\\040:/system/etc",
            "$path\\,bad:/system/etc", "$path\\054:/system/etc", "$path:/system/etc,lowerdir+=/other")) {
            assertEquals(s, SlmState.UNKNOWN, local(layer(lower = s)).state)
        }
        for (opt in listOf("upperdir", "workdir")) {
            val writable = local(layer() + ",$opt=/data/adb/m")
            assertEquals(SlmReason.WRITABLE, writable.reason)
            assertTrue(writable.referenced)
        }
        assertEquals(SlmReason.WRITABLE, local(layer().replace(" ro -", " rw -")).reason)
        fun chain(n: Int) = (1 until n).joinToString(":") { "$base/a$it/system/etc" } + ":/system/etc"
        assertEquals(SlmState.HIT, local(layer(lower = chain(64))).state)
        assertEquals(SlmReason.LIMIT, local(layer(lower = chain(65))).reason)
        val mismatch = SystemlessReview(SlmMode.BOTH, { listOf(root, layer()) }, { version }, { SLM_BASE })
            .run { scan(it, magic = 0xef53) }
        assertEquals(SlmReason.TYPE, mismatch.evaluate()[1].reason)
    }

    @Test fun stockLayoutsAndDebugMountNeverAddReferences() {
        val stocks = listOf("/system/app", "/system/priv-app", "/system/etc/permissions",
            "/system/framework", "/system/etc/sysconfig", "/system_ext/etc/permissions")
        val rows = stocks.mapIndexed { i, p ->
            val layers = when (i) {
                3 -> "/product/pangu$p/:$p"
                4 -> "/mnt/vendor/mi_ext$p/:$p"
                5 -> "/mnt/vendor/mi_ext$p:$p"
                else -> "/mnt/vendor/mi_ext$p/:/product/pangu$p/:$p"
            }
            (10+i).toString() + " 1 0:4 / $p ro,relatime - overlay overlay ro,seclabel,lowerdir=$layers"
        }
        val stock = round(rows + root)
        assertTrue(stock.report!!.findings.isEmpty())
        assertTrue(stock.evaluate().all { it.reason == SlmReason.ABSENT })
        assertTrue(round(rows + root, SlmMode.OVERLAY).evaluate(revision = 2).all { it.reason == SlmReason.ABSENT })
        val debug = round(listOf(root, layer("/system") + ",upperdir=/mnt/scratch/overlay/system/upper"))
        assertTrue(debug.evaluate().none { it.state == SlmState.HIT })
    }

    @Test fun ancestorAndRestrictedRelativeLayout() {
        val top = "3 2 1:3 / /system ro - ext4 disk ro"
        val hidden = round(listOf(root, system, top, layer(parent = 2)))
        assertEquals(SlmReason.HIDDEN, hidden.evaluate()[1].reason)
        assertTrue(hidden.evaluate()[1].original)
        val visible = round(listOf(root, top, system, layer(parent = 3)))
        assertEquals(SlmReason.AMBIGUOUS, visible.evaluate()[0].reason)
        assertEquals(SlmLink.NEW, visible.evaluate()[1].link)
        val relative = layer(lower = "$base/a/system/etc:./etc", parent = 2)
        val r = round(listOf(root, system, relative))
        assertEquals(SlmReason.RELATIVE, r.evaluate()[1].reason)
        assertEquals(SlmLayout.RELATIVE, r.evaluate(relativeVerified = true)[1].layout)
        for (rows in listOf(listOf(root, relative.replace("7 2", "7 1")),
            listOf(root, system, top, relative.replace("7 2", "7 3")),
            listOf(root, system, relative.replace("./etc", "././etc")))) {
            assertEquals(SlmState.UNKNOWN, round(rows).evaluate(true)[1].state)
        }
    }

    @Test fun existingLinkMissingOrAmbiguousFindingAndIsolation() {
        val named = layer(source = "APatch")
        val other = layer("/system", source = "other").replace("7 1", "6 1")
        for (rows in listOf(listOf(root, named), listOf(root, other, layer(source = "APatch", parent = 6)))) {
            val r = round(rows)
            val report = r.report!!
            val before = ReportExporter.export(report.copy(elapsedMs = 0), nowMs = 42)
            val model = ReportPresenter.present(report)
            assertEquals(SlmLink.OVERLAP, r.evaluate()[1].link)
            assertEquals(model, ReportPresenter.present(report))
            assertEquals(before, ReportExporter.export(report.copy(elapsedMs = 0), nowMs = 42))
            assertEquals(before, ReportExporter.export(scan({ rows }).copy(elapsedMs = 0), nowMs = 42))
        }
        val rows = listOf(root, named)
        fun altered(change: (CollectorResult) -> CollectorResult) =
            SystemlessReview(SlmMode.BOTH, { rows }, { version }, { SLM_BASE }).run { read ->
                val r = scan(read)
                r.copy(collectorResults = r.collectorResults.map(change))
            }.evaluate()[1]
        assertEquals(SlmLink.UNKNOWN, altered { it.copy(findings = it.findings + it.findings) }.link)
        assertEquals(SlmLink.UNKNOWN, altered { it.copy(meta = it.meta - "root.0") }.link)
        val missing = altered { it.copy(findings = emptyList()) }
        assertEquals(SlmState.HIT, missing.state)
        assertEquals(SlmLink.NONE, missing.link)
        assertFalse(missing.original)
        val secret = "privateToken123"
        for (row in listOf(layer(source = secret), layer(lower = "$base/$secret/system/etc:/system/etc"), secret)) {
            assertFalse(round(listOf(root, row)).evaluate().any { secret in it.receipt() || '/' in it.receipt() })
        }
    }

    private val data = "8 1 8:1 / /data rw - f2fs user rw"
    private val file = "9 1 8:1 /adb/modules/a/system/etc/hosts /system/etc/hosts ro - f2fs user ro"
    private fun SlmRound.fileProof(regular: Boolean) =
        FileProof(table!!.at(SlmTarget.F1.path).single(), regular)

    @Test fun fileRequiresSameRoundTypeAndMatchingSource() {
        val image = "8 1 8:2 / $base rw - ext4 image rw"
        val child = "9 1 8:2 /a/system/etc/hosts /system/etc/hosts ro - ext4 image ro"
        for ((rows, expected) in listOf(listOf(root, data, file) to SlmLayout.DIRECTORY,
            listOf(root, image, child) to SlmLayout.IMAGE)) {
            val r = round(rows)
            val unverified = r.evaluate().last()
            assertEquals(SlmReason.FILE_UNKNOWN, unverified.reason)
            assertEquals(expected, unverified.layout)
            assertEquals(SlmState.UNKNOWN, r.evaluate(proof = round(rows).fileProof(true)).last().state)
            assertEquals(SlmState.MISS, r.evaluate(proof = r.fileProof(false)).last().state)
            val verified = r.evaluate(proof = r.fileProof(true)).last()
            assertEquals(SlmState.HIT, verified.state)
            assertFalse(verified.original)
            assertEquals(SlmLink.NONE, verified.link)
            assertEquals(0, r.report!!.verdict.riskScore)
        }
        val restored = round(listOf(root, "9 1 1:1 /system/etc/hosts /system/etc/hosts ro - ext4 disk ro"))
        assertEquals(SlmReason.ORIGINAL, restored.evaluate(proof = restored.fileProof(true)).last().reason)
        assertEquals(SlmReason.FILE_UNKNOWN, restored.evaluate().last().reason)
        assertEquals(SlmReason.ABSENT, round(listOf(root, data)).evaluate().last().reason)
        for (rows in listOf(listOf(root, file), listOf(root, data, file.replace("9 1 ", "9 8 ")),
            listOf(root, data, file.replace("hosts /", "hosts.old /")), listOf(root, data, file, file),
            listOf(root, data, file.replace("user ro", "other ro")), listOf(root, image, file))) {
            assertEquals(SlmState.UNKNOWN, round(rows).evaluate().last().state)
        }
    }

    @Test fun bothRoutesShareOnlyOneRead() {
        val excluded = listOf("10 1 0:3 / /apex/com.android.art ro - ext4 art ro",
            "11 10 0:4 / /apex/com.android.art/bin/dex2oat ro - ext4 art ro",
            "12 1 0:5 / /system/etc/security/cacerts rw - tmpfs target rw",
            "13 1 0:6 / /apex/com.android.runtime ro - ext4 runtime ro")
        val control = round(excluded + root)
        assertTrue(control.evaluate().all { it.reason == SlmReason.ABSENT })
        val rows = listOf(root, data, layer(), file.replace("9 1 ", "9 7 "))
        val both = round(rows)
        val overlay = round(rows, SlmMode.OVERLAY)
        val bind = round(rows, SlmMode.FILE)
        for (r in listOf(overlay, bind, both)) {
            assertEquals(1, r.reads)
            assertEquals(both.report!!.verdict, r.report!!.verdict)
            assertEquals(both.report.findings, r.report.findings)
            assertTrue(r.evaluate().none { it.receipt().contains("hosts") })
        }
        assertEquals(overlay.evaluate().take(2), both.evaluate().take(2))
        assertEquals(bind.evaluate().last(), both.evaluate().last())
        assertEquals(SlmState.HIT, both.evaluate()[1].state)
        assertEquals(SlmReason.FILE_UNKNOWN, both.evaluate().last().reason)
        val hidden = round(listOf(root, data, layer(), file))
        assertEquals(SlmReason.HIDDEN, hidden.evaluate().last().reason)
        val stacked = round(rows + file.replace("9 1 ", "14 9 "))
        assertEquals(SlmReason.AMBIGUOUS, stacked.evaluate().last().reason)
    }

    private val mixed = "7 1 0:7 / /system/etc rw,relatime - overlay APatch " +
        "ro,seclabel,lowerdir=/mnt/test_root/session/demo/system/etc:/system/etc"

    @Test fun r2TwoFlagGroupsAndExplicitLayers() {
        fun parse(row: String) = OverlayReview.parse(
            requireNotNull(com.detectany.collectors.fsprobe.MountInfoParser.parseLine(row)))
        for (m in listOf("ro", "rw")) for (s in listOf("ro", "rw")) {
            val row = mixed.replace("rw,relatime", "$m,relatime").replace("ro,seclabel", "$s,seclabel")
            for ((options, expected) in listOf("" to ExplicitLayer.NONE, ",upperdir=/u" to ExplicitLayer.UPPER,
                ",workdir=/w" to ExplicitLayer.WORK, ",upperdir=/u,workdir=/w" to ExplicitLayer.BOTH)) {
                val v = parse(row + options)
                val ro = m == "ro" || s == "ro"
                assertEquals(if (ro) ViewMode.RO else ViewMode.RW, v.flags.effective)
                assertEquals(expected, v.flags.explicit)
                assertEquals(when {
                    options.isNotEmpty() -> SlmReason.LAYERED
                    ro -> null
                    else -> SlmReason.NOT_RO
                }, v.reason)
            }
        }
        for (bad in listOf("rw", "ro", "ro=1", "upperdir=", "workdir", "workdir=../bad",
            "upperdir=/a,upperdir=/b", "lowerdir=/x", "lowerdir+=/x", "x=\\054", "datadir=/bad")) {
            assertEquals(bad, SlmReason.MALFORMED, parse("$mixed,$bad").reason)
        }
        for (row in listOf(mixed.replace("rw,", ""), mixed.replace("ro,", ""),
            mixed.replace("rw,", "rw,rw,"), mixed.replace("ro,", "ro,rw,"),
            mixed.replace("ro,", "ro=1,"), mixed + ":", mixed + "\\", mixed + ",",
            mixed.replace(":/system", "::/system"), mixed.replace("rw,", "rw,workdir=/bad,"))) {
            assertEquals(SlmReason.MALFORMED, parse(row).reason)
        }
    }

    private fun review2(vararg rows: String, fixture: Boolean = false, relative: Boolean = false) =
        round(listOf(root) + rows, SlmMode.OVERLAY)
            .evaluate(relativeVerified = relative, revision = 2, hybridFixture = fixture)[1]

    @Test fun r2SelectionAndSharedInput() {
        val mode = SlmMode.OVERLAY
        assertEquals(1, selectedRevision(null, mode, ScanTier.L2))
        assertEquals(1, selectedRevision("1", SlmMode.BOTH, ScanTier.L3))
        for (arg in listOf("", "0", "02", " 2", "3")) assertNull(selectedRevision(arg, mode, ScanTier.L2))
        for (other in SlmMode.entries - mode) assertNull(selectedRevision("2", other, ScanTier.L2))
        assertNull(selectedRevision("2", mode, ScanTier.L1))
        for (tier in listOf(ScanTier.L2, ScanTier.L3)) {
            assertEquals(2, selectedRevision("2", mode, tier))
            var count = 0
            val review = SystemlessReview(mode, { count++; listOf(root, mixed) }, { version.copy(tier = tier) }, { SLM_BASE })
            val r = review.run { scan(it, tier) }
            assertEquals(SlmReason.WRITABLE, r.evaluate()[1].reason)
            val rows = r.evaluate(revision = 2)
            assertEquals(2, rows.size)
            assertEquals("O2 UNKNOWN UNVERIFIED HYBRID true true NONE RW RO RO NONE UNVERIFIED", rows[1].receiptV2())
            assertEquals(rows, r.evaluate(revision = 2))
            assertEquals(1, count)
            assertNull(r.stable)
            assertTrue(r.evaluate(revision = 3).isEmpty())
        }
        val parallel = (0 until 8).map { i -> CompletableFuture.supplyAsync {
            review2(if (i % 2 == 0) mixed else layer()).reason
        } }
        for ((i, future) in parallel.withIndex()) {
            assertEquals(if (i % 2 == 0) SlmReason.UNVERIFIED else SlmReason.STRUCTURE, future.get(5, TimeUnit.SECONDS))
        }
        var current = version
        fun review() = SystemlessReview(mode, { listOf(root, mixed) }, { current }, { SLM_BASE })
        assertTrue(review().run { null }.evaluate(revision = 2).all { it.reason == SlmReason.CANCELLED })
        val changed = review().run { scan(it).also { current = version.copy(rules = 5) } }
        assertEquals(SlmReason.VERSION, changed.evaluate(revision = 2)[1].reason)
    }

    @Test fun r2TemplatesAreIndependentOfLabels() {
        val h = "/mnt/test_root/session"
        val point = "/system/etc"
        for (prefix in listOf(base, "/data/adb/modules/meta-overlayfs/mnt", h)) {
            for (source in listOf("APatch", "overlay")) {
                val row = layer(source = source, lower = "$prefix/renamed$point:$prefix/b$point:$point")
                val hit = review2(row, fixture = true)
                assertEquals(SlmState.HIT, hit.state)
                assertEquals(if (source == "APatch") SlmLink.OVERLAP else SlmLink.NEW, hit.link)
                assertEquals(if (prefix == h) SlmLayout.HYBRID else SlmLayout.ABSOLUTE, hit.layout)
                assertEquals(TemplateStatus.VERIFIED, hit.template)
                assertFalse(hit.receiptV2().contains("renamed"))
                assertFalse(hit.receiptV2().contains(source))
            }
        }
        for (path in listOf("$h/a$point:$base/a$point:$point", "$base/a$point:/data/adb/modules/meta-overlayfs/mnt/b$point:$point")) {
            assertEquals(TemplateStatus.CONFLICT, review2(layer(lower = path), fixture = true).template)
        }
        for (path in listOf("$h/a$point:$h/a$point:$point", "$h/a$point:./etc", "$h/a$point:/system/other",
            "$h/a$point/extra:$point", "$h-extra/a$point:$point", "$base-extra/a$point:$point", "$point:$h/a$point")) {
            val v = review2(layer(lower = path), fixture = true, relative = true)
            assertNotEquals(SlmState.HIT, v.state)
            assertEquals(SlmLink.NONE, v.link)
        }
        val rel = layer(lower = "$base/a$point:./etc", parent = 2)
        assertEquals(SlmReason.RELATIVE, review2(system, rel).reason)
        assertEquals(SlmLayout.RELATIVE, review2(system, rel, relative = true).layout)
        fun chain(n: Int) = (1 until n).joinToString(":") { "$base/a$it$point" } + ":$point"
        assertEquals(SlmState.HIT, review2(layer(lower = chain(64))).state)
        assertEquals(SlmReason.LIMIT, review2(layer(lower = chain(65))).reason)
    }

    @Test fun r2VendorCounterexamplesAndVisibility() {
        for (point in listOf("/product/example", "/system/etc")) for (end in listOf(point, "/product/other")) {
            val row = "7 1 0:7 / $point rw - overlay APatch ro,lowerdir=/mnt/vendor/mi_ext$point:$end"
            val r = round(listOf(root, row), SlmMode.OVERLAY)
            val v = r.evaluate(revision = 2)[1]
            assertEquals(SlmLink.NONE, v.link)
            assertEquals(scan({ listOf(root, row) }).findings, r.report!!.findings)
            if (point == "/system/etc") {
                assertEquals(SlmReason.OTHER, v.reason)
                assertEquals(ViewMode.RO, v.flags.effective)
                assertTrue(v.referenced)
            } else assertEquals(SlmReason.ABSENT, v.reason)
        }
        val top = "3 2 1:3 / /system ro - ext4 disk ro"
        assertEquals(SlmReason.HIDDEN, review2(system, top, layer(parent = 2)).reason)
        assertEquals(SlmState.HIT, review2(system, top, layer(parent = 3)).state)
        assertEquals(SlmReason.AMBIGUOUS, review2(layer(), layer().replace("7 1", "8 7")).reason)
        assertEquals(SlmReason.LAYERED, review2(layer() + ",upperdir=/mnt/scratch/overlay/system/upper").reason)
        val mismatch = SystemlessReview(SlmMode.OVERLAY, { listOf(root, layer()) }, { version }, { SLM_BASE })
            .run { scan(it, magic = 0xef53) }
        assertEquals(SlmReason.TYPE, mismatch.evaluate(revision = 2)[1].reason)
    }

    @Test fun r2SameRoundLinksOnly() {
        val rows = listOf(root, mixed)
        fun altered(change: (CollectorResult) -> CollectorResult) =
            SystemlessReview(SlmMode.OVERLAY, { rows }, { version }, { SLM_BASE }).run { read ->
                val r = scan(read)
                r.copy(collectorResults = r.collectorResults.map(change))
            }.evaluate(revision = 2, hybridFixture = true)[1]
        assertEquals(SlmLink.UNKNOWN, altered { it.copy(findings = it.findings + it.findings) }.link)
        assertEquals(SlmLink.UNKNOWN, altered {
            it.copy(findings = it.findings + it.findings.first().copy(raw = mapOf("mountPoint" to "/other")))
        }.link)
        assertEquals(SlmLink.UNKNOWN, altered { it.copy(meta = it.meta + ("root.0" to "wrong")) }.link)
        assertEquals(SlmLink.NONE, altered { it.copy(findings = emptyList()) }.link)
        assertEquals(SlmLink.UNKNOWN, round(rows, SlmMode.OVERLAY, "old")
            .evaluate(revision = 2, hybridFixture = true)[1].link)
        val r = round(rows, SlmMode.OVERLAY)
        val report = r.report!!
        val expected = scan({ rows })
        val before = ReportExporter.export(expected.copy(elapsedMs = 0), nowMs = 42)
        assertEquals(SlmLink.OVERLAP, r.evaluate(revision = 2, hybridFixture = true)[1].link)
        assertEquals(expected.verdict, report.verdict)
        assertEquals(expected.findings, report.findings)
        assertEquals(before, ReportExporter.export(report.copy(elapsedMs = 0), nowMs = 42))
        for (row in listOf("privateToken", mixed + ",privateToken=", mixed.replace("demo", "privateToken"))) {
            assertFalse(review2(row).receiptV2().contains("privateToken"))
        }
    }

    @Test fun e076OriginalReceiptStaysFrozen() {
        val r = round(listOf(root, mixed), SlmMode.OVERLAY)
        assertEquals("O2 MISS WRITABLE OTHER true true NONE", r.evaluate()[1].receipt())
        assertEquals(1, r.reads)
    }

    @Test fun previousBuildWithSameIndexIsExplorationOnly() {
        val rows = listOf(root, "5 1 1:1 / /system ro - overlay overlay ro,lowerdir=/data/adb_backup")
        val old = round(rows, build = "history")
        val fixed = round(rows)
        assertFalse(old.baseline)
        assertTrue(fixed.baseline)
        assertEquals(old.report!!.findings.single().ruleId, fixed.report!!.findings.single().ruleId)
        assertFalse(baselineMatches(SLM_BASE, version.copy(rules = 3)))
    }
}
