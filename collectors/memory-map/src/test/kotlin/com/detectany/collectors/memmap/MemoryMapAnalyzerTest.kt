package com.detectany.collectors.memmap

import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Test parsing, cross-view checks and the controlled allocation. */
class MemoryMapAnalyzerTest {

    @Test
    fun detectsInjectedMemfd() {
        val maps = listOf(
            MapEntry(0x1000, 0x2000, "r-xp", null),
            MapEntry(0x3000, 0x4000, "r-xp", "/memfd:jit-cache-zygisk_lsposed (deleted)"),
        )
        val f = MemoryMapAnalyzer.analyze(maps, emptyMap(), emptyList(), emptyList(), 1)
        assertEquals(1, f.size)
        assertEquals(Confidence.B, f[0].confidence)
        assertEquals(Finding.Category.ZYGISK, f[0].category)
    }

    @Test
    fun detectsKnownHookPaths() {
        val maps = listOf(MapEntry(0x1000, 0x2000, "r-xp", "/data/adb/lspd/liblspd.so"))
        val f = MemoryMapAnalyzer.analyze(maps, emptyMap(), emptyList(), emptyList(), 1)
        assertTrue(f.any { it.ruleId == "mem.known_path" && it.framework == "lsposed" })
    }

    @Test
    fun detectsLibartCowDirty() {
        val maps = listOf(MapEntry(0x5000, 0x6000, "r-xp", "/apex/com.android.art/lib64/libart.so"))
        val f = MemoryMapAnalyzer.analyze(maps, mapOf(0x5000L to 4L), emptyList(), emptyList(), 1)
        assertTrue(f.any { it.ruleId == "mem.libart_cow" && it.detail.contains("4KB") })
    }

    @Test
    fun detectsFdPointingToDataAdb() {
        val f = MemoryMapAnalyzer.analyze(emptyList(), emptyMap(), listOf("/data/adb/modules/zygisksu/x.so"), emptyList(), 1)
        assertEquals("mem.fd_data_adb", f.single().ruleId)
    }

    @Test
    fun detectsHiddenMappingSolistVsMaps() {
        // The loader lists a library absent from maps.
        val maps = listOf(MapEntry(0x1000, 0x2000, "r-xp", "/system/lib64/libc.so"))
        val solist = listOf("/system/lib64/libc.so\t4096", "/data/local/tmp/libx.so\t36864")
        val f = MemoryMapAnalyzer.analyze(maps, emptyMap(), emptyList(), solist, 1)
        assertTrue(f.any { it.ruleId == "mem.hidden_mapping" && it.detail.contains("libx.so") })
    }

    @Test
    fun rwxSelfProbeInvisibleIsStrongFinding() {
        val f = MemoryMapAnalyzer.analyze(emptyList(), emptyMap(), emptyList(), emptyList(), 0)
        val strong = f.single()
        assertEquals("mem.maps_tampered", strong.ruleId)
        assertEquals(Confidence.A, strong.confidence)
    }

    @Test
    fun cleanEnvironmentNoFindings() {
        val maps = listOf(
            MapEntry(0x1000, 0x2000, "r-xp", "/system/lib64/libc.so"),
            MapEntry(0x3000, 0x3400, "rw-p", "[anon:.bss]"),
        )
        val solist = listOf("/system/lib64/libc.so\t4096")
        assertEquals(0, MemoryMapAnalyzer.analyze(maps, emptyMap(), emptyList(), solist, 1).size)
    }

    @Test
    fun decodeOffsetsAreBytesAndFallbackChecksEveryLine() {
        val row = "1000-2000 r-xp 0 00:00 0 /data/\u76ee\u5f55.so"
        val bytes = "$row\n".toByteArray()
        val path = row.indexOf('/').toLong()
        val fields = longArrayOf(0x1000, 0x2000, 10, path, bytes.size - path - 1)
        val expected = MapsParser.parse(listOf(row))
        assertEquals(expected, MapsParser.decodeSnapshot(bytes, fields))
        assertEquals(expected, MapsParser.decodeSnapshot(bytes, null))
        kotlin.test.assertFailsWith<IllegalStateException> {
            MapsParser.decodeSnapshot("$row\nbroken\n".toByteArray(), null)
        }
        kotlin.test.assertFailsWith<IllegalStateException> {
            MapsParser.decodeSnapshot(bytes, fields.copyOf(4))
        }
    }

    @Test
    fun snapshotOrderAndIndependentProbeArePreserved() {
        val calls = mutableListOf<String>()
        val probe = MemoryMapCollector(
            solist = { calls += "solist"; emptyList() },
            mapsReader = { calls += "maps"; listOf("1000-2000 r-xp 0 00:00 0 /memfd:test") },
            smapsReader = { calls += "smaps"; emptyList() },
            fdNames = { emptyList() }, rwxProbe = { calls += "probe"; 1 },
        )
        val input = com.detectany.core.model.ScanInput(com.detectany.core.model.ScanTier.L2, 35, 35, null, null)
        assertEquals(com.detectany.core.model.CollectorResult.Status.OK, probe.collect(input).status)
        assertEquals(listOf("solist", "maps", "smaps", "probe"), calls)
    }

    @Test
    fun missingSnapshotAndUnknownVisibilityAreNotEvidence() {
        val input = com.detectany.core.model.ScanInput(com.detectany.core.model.ScanTier.L2, 35, 35, null, null)
        fun scan(lines: List<String>) = MemoryMapCollector(
            mapsReader = { lines }, solist = { listOf("libtest.so\t4096") },
            fdNames = { emptyList() }, rwxProbe = { -1 },
        ).collect(input)
        val row = "1000-2000 r-xp 00000000 00:00 0"
        for (lines in listOf(emptyList(), listOf(row, "bad"))) {
            val result = scan(lines)
            assertEquals(com.detectany.core.model.CollectorResult.Status.BLOCKED, result.status)
            assertTrue(result.findings.isEmpty())
        }
        val result = scan(listOf(row))
        assertEquals(com.detectany.core.model.CollectorResult.Status.DEGRADED, result.status)
        assertTrue(result.findings.isEmpty())
    }
}
