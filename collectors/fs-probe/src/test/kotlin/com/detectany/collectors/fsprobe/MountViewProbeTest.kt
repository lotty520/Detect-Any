package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.model.SignatureEntries
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MountViewProbeTest {
    private val root = "1 0 254:1 / / ro - ext4 test ro"
    private val overlay = "4 1 0:4 / /system/etc ro - overlay Provider ro"
    private val pair = SignatureEntries.MountPair("Provider", "test", "/debug_ramdisk", "tmpfs", "/debug_ramdisk/pts", "devpts")
    private val primary = listOf(
        "2 1 0:2 / /debug_ramdisk rw - tmpfs Provider rw",
        "3 2 0:3 / /debug_ramdisk/pts rw - devpts Provider rw",
    )
    private val native = SignatureEntries.MountChecks(devpts = true)
    private val view = SignatureEntries.MountChecks(overlaySource = "Provider")
    private val stats = listOf(
        "device Provider mounted on /system/etc with fstype overlay",
        "device Provider mounted on /debug_ramdisk with fstype tmpfs",
        "device Provider mounted on /debug_ramdisk/pts with fstype devpts",
    )
    private val nodes = mapOf(
        "/debug_ramdisk" to MountNode(1), "/debug_ramdisk/pts" to MountNode(2),
        "/dev/pts" to MountNode(3), "/debug_ramdisk/pts/ptmx" to MountNode(2, 5),
        "/dev/pts/ptmx" to MountNode(3, 5),
    )
    private val ids = mapOf("/system/etc" to 4L, "/system/etc/fonts.xml" to 4L,
        "/system/etc/hosts" to 4L, "/system/bin/sh" to 1L)
    private val types = mapOf("/" to 0xef53L, "/debug_ramdisk" to 0x01021994L,
        "/debug_ramdisk/pts" to 0x1cd1L, "/dev/pts" to 0x1cd1L, "/system/etc" to 0x794c7630L)

    private fun scan(
        checks: SignatureEntries.MountChecks? = native,
        rows: List<String> = listOf(root),
        read: () -> List<String> = { rows },
        statistics: () -> List<String> = { stats },
        metadata: (String) -> MountNode? = nodes::get,
        fd: (String) -> Long? = ids::get,
        magic: Map<String, Long> = types,
        config: SignatureEntries.MountPair? = pair,
        alternatives: List<SignatureEntries.MountPair> = emptyList(),
        tier: ScanTier = ScanTier.L2,
    ) = MountCollector(
        mountInfoReader = read, filesystemsReader = { emptyList() }, deviceModel = { "test" },
        overlaySources = mapOf("Provider" to "test"), stDevPaths = emptyList(),
        statfsSampler = { path -> magic[path]?.let { longArrayOf(0, 0, it, 0, 0) } ?: longArrayOf(1, 2, 0, 0, 0) },
        mountChecks = checks, mountPair = config, alternateLayouts = alternatives, views = MountViewProbe(metadata, fd, statistics),
    ).collect(ScanInput(tier, 35, 35, null, null))

    @Test fun layoutCaptureReusesOriginalReadsAndRejectsOverflow() {
        val checks = native.copy(overlaySource = pair.source)
        val providers = mapOf(pair.source to pair.framework)
        val plan = SignatureEntries(filesystems = defaultFsEntries(), mountPair = pair, mountChecks = checks)
        val calls = mutableListOf<String>()
        val input = ScanInput(ScanTier.L2, 35, 35, null, null)
        fun source(rows: List<String>) = MountCollector(
            mountInfoReader = { calls.add("view"); rows }, filesystemsReader = { calls.add("fs"); emptyList() },
            deviceModel = { "test" }, stDevPaths = emptyList(), mountPair = pair, mountChecks = checks,
            overlaySources = providers, statfsSampler = { path ->
                calls.add("type:$path")
                longArrayOf(0, 0, types.getValue(path), 0, 0)
            },
            views = MountViewProbe({ calls.add("node:$it"); nodes[it] }, { calls.add("id:$it"); ids[it] },
                { calls.add("stats"); stats }),
        )
        for (rows in listOf(listOf(root, overlay) + primary, listOf(root), primary + "invalid",
            List(64) { overlay }, List(65) { overlay })) {
            calls.clear()
            val original = source(rows).collect(input)
            val trace = calls.toList()
            calls.clear()
            val observer = source(rows).observeLayout(plan, null, emptyList(), providers)
            assertEquals(original, observer.collect(input))
            assertEquals(trace, calls)
            if (rows.size > 64) {
                assertNull(observer.layout)
                assertTrue(observer.relations != null)
            } else {
                val layout = checkNotNull(observer.layout)
                assertEquals(rows.count { it == overlay }, layout.overlays.size)
                assertEquals(rows.containsAll(primary) && "invalid" !in rows, layout.pair)
                assertTrue(layout.shapeConfirmed)
                assertEquals(rows.size < 64 && "invalid" !in rows, layout.overlayConfirmed)
                assertEquals(overlay in rows, layout.etcDeclared)
            }
        }
    }

    @Test fun compatibilityIsMemoryOnlyAndShapeIsNotRescored() {
        val alt = pair.copy(parentPoint = "/sbin", childPoint = "/sbin/pts")
        val rows = listOf(root) + primary.map { it.replace("/debug_ramdisk", "/sbin") }
        val accessed = mutableListOf<String>()
        val result = scan(rows = rows, alternatives = listOf(alt), metadata = {
            accessed += it
            nodes[it]
        })
        assertTrue(accessed.isNotEmpty() && accessed.none { it.startsWith("/sbin") })
        assertEquals("match", result.meta["devptsShape"])
        assertEquals("mount.native_pair", result.findings.single().ruleId)
        assertEquals("mount.devpts_shape", scan(rows = rows).findings.single().ruleId)
        assertEquals(scan(rows = primary), scan(rows = primary, alternatives = listOf(alt)))
    }

    @Test fun corroborationDoesNotChangeEitherFindingOrAddPoints() {
        val rows = listOf(root, overlay) + primary
        val old = scan(null, rows)
        val result = scan(native.copy(overlaySource = "Provider"), rows)
        assertEquals(old.findings, result.findings)
        assertEquals(2, result.findings.size)
        for (key in listOf("devptsShape", "nativeStats", "overlayView")) assertEquals("match", result.meta[key])
        assertEquals(old.meta["root.0"], result.meta["root.0"])
        assertEquals(old.meta["root.1"], result.meta["root.1"])
    }

    @Test fun shapeNeedsNoTablesOrProviderAndReportsReducedCoverage() {
        val result = scan(read = { throw IOException() }, statistics = { throw SecurityException() })
        assertEquals(CollectorResult.Status.DEGRADED, result.status)
        val f = result.findings.single()
        assertEquals("mount.devpts_shape", f.ruleId)
        assertEquals(f.ruleId, result.meta["root.0"])
        assertEquals(Confidence.C, f.confidence)
        assertNull(f.framework)
        assertEquals(mapOf("evidence" to "separate_devpts"), f.raw)
        assertEquals(result.findings, scan(tier = ScanTier.L3).findings)
        assertEquals(CollectorResult.Status.BLOCKED, scan(null, read = { throw IOException() }).status)
    }

    @Test fun partialOrContradictoryShapeIsNotEvidence() {
        for (path in nodes.keys) assertTrue(scan(metadata = (nodes - path)::get).findings.isEmpty())
        for (path in listOf(pair.parentPoint, pair.childPoint, "/dev/pts")) {
            assertTrue(scan(magic = types - path).findings.isEmpty())
        }
        for (bad in listOf(MountNode(3, 5), MountNode(2, 6), MountNode(2))) {
            assertTrue(scan(metadata = (nodes + ("/debug_ramdisk/pts/ptmx" to bad))::get).findings.isEmpty())
        }
        assertTrue(scan(metadata = (nodes + ("/dev/pts" to MountNode(2)))::get).findings.isEmpty())
        for (rows in listOf(primary.take(1), primary + primary, primary + "bad row",
            primary.map { it.replace("Provider", "other") })) {
            assertTrue(scan(rows = rows).findings.isEmpty())
        }
        assertEquals("mount.native_pair", scan(rows = primary, metadata = { throw SecurityException() }).findings.single().ruleId)
    }

    @Test fun disabledOrUnapprovedPathsDoNoExtraIo() {
        fun fail(): Nothing = error("unexpected mount check")
        for (c in listOf(null, SignatureEntries.MountChecks(), view.copy(overlaySource = "unknown"))) {
            assertTrue(scan(c, statistics = { fail() }, metadata = { fail() }).findings.isEmpty())
        }
        assertTrue(scan(native, config = null, metadata = { fail() }).findings.isEmpty())
        assertTrue(scan(native, config = pair.copy(parentPoint = "/other"), metadata = { fail() }).findings.isEmpty())
        assertTrue(scan(native.copy(overlaySource = "Provider"), tier = ScanTier.L1,
            statistics = { fail() }, metadata = { fail() }).findings.isEmpty())
    }

    @Test fun overlayNeedsExactStableStatsFdAndControl() {
        val result = scan(view)
        val hit = result.findings.single()
        assertEquals("mount.overlay_view", hit.ruleId)
        assertEquals("test", hit.framework)
        assertEquals(Confidence.C, hit.confidence)
        assertEquals(hit.ruleId, result.meta["root.0"])
        assertEquals(setOf("source", "mountPoint", "fstype"), hit.raw.keys)
        for (path in ids.keys) {
            assertTrue(scan(view, fd = (ids - path)::get).findings.isEmpty())
            assertTrue(scan(view, fd = (ids + (path to 9L))::get).findings.isEmpty())
        }
        for (rows in listOf(stats + stats.first(), stats.drop(1), stats.map { it.replace("Provider", "Provider2") })) {
            assertTrue(scan(view, statistics = { rows }).findings.isEmpty())
        }
        var reads = 0
        assertTrue(scan(view, read = { if (reads++ == 0) listOf(root) else listOf(root, overlay) }).findings.isEmpty())
        assertTrue(scan(view, rows = listOf(root, "bad row")).findings.isEmpty())
        assertTrue(scan(view, rows = listOf(root, "4 1 0:4 / /other rw - tmpfs none rw")).findings.isEmpty())
        assertTrue(scan(view, magic = types - "/system/etc").findings.isEmpty())
        assertTrue(scan(view, statistics = { throw IOException() }).findings.isEmpty())
        assertTrue(scan(view, fd = { throw SecurityException() }).findings.isEmpty())
        assertEquals(scan(null, listOf(root, overlay)).findings,
            scan(view, listOf(root, overlay), fd = { throw IOException() }).findings)
    }
}
