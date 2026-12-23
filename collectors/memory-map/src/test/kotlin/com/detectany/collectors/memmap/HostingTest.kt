package com.detectany.collectors.memmap

import com.detectany.core.model.*
import com.detectany.data.signature.hostingTemplate
import com.detectany.identity.ModuleFamily
import kotlin.test.*

/** RI-FR-012. Run against both build variants with no observer installed. */
class HostingTest {
    private val root = "/data/app/~~fixture/this-1"
    private val other = "/data/app/~~fixture/this-10"
    private val own = "$root/base.apk!/lib/arm64-v8a/libdetectany_native.so\t4096"
    private fun module(kind: ModuleFamily) = hostingTemplate.names.entries.first { it.value == kind }.key
    private val engine = "$other/lib/arm64/${module(ModuleFamily.ENGINE)}\t4200"
    private val bridge = "$other/lib/arm64/${module(ModuleFamily.BRIDGE)}\t4300"
    private val complete = listOf(own, engine, bridge)
    private fun scan(
        rows: List<String> = complete, tier: ScanTier = ScanTier.L2, visibility: Int = 1,
        base: () -> String? = { "$root/base.apk" },
    ): CollectorResult {
        var reads = 0
        val result = MemoryMapCollector(
            mapsReader = { listOf("1000-2000 r-xp 00000000 00:00 0 $root/base.apk") },
            smapsReader = { emptyList() }, fdNames = { emptyList() },
            solist = { reads++; rows }, rwxProbe = { visibility },
            installation = { base() to emptyArray() },
        ).collect(ScanInput(tier, 33, 35, null, null))
        assertEquals(1, reads)
        assertFalse(result.meta.keys.any { it.startsWith("cs.") })
        assertEquals(if (visibility < 0) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK, result.status)
        return result
    }

    @Test fun oneWeakObservationEvenWithoutMappingGaps() {
        for (tier in listOf(ScanTier.L2, ScanTier.L3)) {
            val hit = scan(complete + complete, tier).findings.single()
            assertEquals("hosting.droidplugin", hit.ruleId)
            assertEquals(Finding.Category.VIRTUAL_ENV, hit.category)
            assertEquals(Confidence.C, hit.confidence)
            assertTrue(hit.raw.isEmpty())
            assertFalse(hit.detail.contains("/data/") || hit.detail.contains(".so"))
        }
    }

    @Test fun incompleteSameOrAmbiguousSourcesDoNotQualify() {
        for (rows in listOf(complete.drop(1), complete.dropLast(1), listOf(own, bridge),
            complete.map { it.replace(other, root) }, complete + engine.replace(other, root),
            listOf(own, engine, bridge.replace(other, root)), complete + "invalid")) {
            assertTrue(scan(rows).findings.isEmpty())
        }
        assertTrue(scan(tier = ScanTier.L1) { fail("L1 installation lookup") }.findings.isEmpty())
        assertTrue(scan(visibility = -1) { fail("unavailable lookup") }.findings.isEmpty())
        assertTrue(scan { null }.findings.isEmpty())
        val missing = complete + "/fixture/other.so\t9000"
        val failed = scan(missing) { throw SecurityException("private") }
        assertEquals("mem.hidden_mapping", failed.findings.single().ruleId)
        assertEquals(failed.findings, scan(missing).findings.filterNot { it.ruleId == "hosting.droidplugin" })
    }
}
