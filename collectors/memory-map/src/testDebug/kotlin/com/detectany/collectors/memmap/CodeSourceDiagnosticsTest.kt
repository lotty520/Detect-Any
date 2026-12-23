package com.detectany.collectors.memmap

import com.detectany.core.model.ScanTier
import com.detectany.data.signature.hostingTemplate
import com.detectany.identity.*
import kotlin.test.*

class CodeSourceDiagnosticsTest {
    private val target = "/data/app/~~group/fixture-1"
    private val other = "/data/app/~~group/fixture-10"
    private val base = "$target/base.apk"
    private val maps = listOf(MapEntry(100, 200, "r-xp", base))
    private val engine = hostingTemplate.names.entries.first { it.value == ModuleFamily.ENGINE }.key
    private val bridge = hostingTemplate.names.entries.first { it.value == ModuleFamily.BRIDGE }.key
    private val linked = listOf(
        "$base!/lib/arm64-v8a/libdetectany_native.so\t120",
        "$other/lib/arm64/$engine\t300",
        "$other/split_config.arm64_v8a.apk!/lib/arm64-v8a/$bridge\t400",
    )
    private val findings = MemoryMapAnalyzer.analyze(maps, emptyMap(), emptyList(), linked, 1)

    @Test fun reusesGapsAndFoldsSplitExtractions() {
        val before = findings.toList()
        val facts = assertNotNull(sourceFacts(base, arrayOf("$target/split_lang.apk"), maps, linked, findings))
        val result = assertNotNull(interpretSources(facts, hostingTemplate))
        assertEquals(ModuleSignal.SUSPECTED_DROIDPLUGIN_HOST, result.signal)
        assertEquals(2, result.engineRootGaps)
        assertEquals(2, facts.gapCount)
        assertFalse(result.mapped)
        assertEquals(before, findings)
        assertFalse(result.project().toString().contains("fixture"))
        assertFalse(result.project().toString().contains(engine))
        val same = linked.map { it.replace(other, target) }
        val rows = MemoryMapAnalyzer.analyze(maps, emptyMap(), emptyList(), same, 1)
        val merged = assertNotNull(sourceFacts(base, null, maps, same, rows))
        assertEquals(ModuleOrigin.SAME, interpretSources(merged, hostingTemplate)?.origin)
    }

    @Test fun exactPathsMissingDataAndBounds() {
        assertEquals(target, installRoot("$target/base.apk"))
        assertEquals(other, installRoot("$other/lib/arm64/$engine"))
        for (path in listOf("$target/../x/base.apk", "$base.old", "/system/app/demo/base.apk",
            "$base!/other/arm64/$engine", "$other/lib/arm64/extra/$bridge", "$target//base.apk"))
            assertNull(installRoot(path))
        assertNull(sourceFacts(base, null, maps, linked, findings + findings))
        assertNull(sourceFacts(base, null, maps, List(1025) { linked.first() }, emptyList()))
        assertNull(sourceFacts(base, Array(65) { base }, maps, linked, findings))
        assertNull(sourceFacts(base, null, emptyList(), linked, findings))
        assertNull(sourceFacts(base, null, maps, listOf("bad"), emptyList()))
        val stale = assertNotNull(sourceFacts(base, arrayOf("$other/split_arm.apk"), maps, linked, findings))
        assertEquals(ModuleOrigin.UNRESOLVED, interpretSources(stale, hostingTemplate)?.origin)
        assertNull(CodeSourceSession.token(ScanTier.L1))
        assertNull(CodeSourceSession.token(ScanTier.L2))
        assertTrue(CodeSourceSession.inspect(null, null).isEmpty())
    }
}
