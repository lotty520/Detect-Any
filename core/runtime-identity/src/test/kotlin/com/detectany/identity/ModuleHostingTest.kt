package com.detectany.identity

import kotlin.test.*

class ModuleHostingTest {
    private val marker = "MarkerModuleQ73.so"
    private val rules = ModuleRules(1, mapOf(marker to ModuleFamily.ENGINE,
        "bridge.so" to ModuleFamily.BRIDGE, "plugin.so" to ModuleFamily.SUPPORT))
    private val own = LinkedModule("libdetectany_native.so", 1, false)
    private val engine = LinkedModule(marker, 2, true)
    private val bridge = LinkedModule("bridge.so", 2, true)
    private fun run(vararg modules: LinkedModule) = interpretSources(
        SourceFacts(1, modules.toList(), setOf(1), modules.count { it.uncovered }), rules)!!

    @Test fun sameInputIndependentRulesAndGapAttribution() {
        val input = SourceFacts(1, listOf(own, engine, bridge, LinkedModule("plugin.so", 2, true),
            LinkedModule("other.so", 3, true), LinkedModule(null, null, true)), setOf(1), 5)
        val result = assertNotNull(interpretSources(input, rules))
        assertEquals(ModuleSignal.SUSPECTED_DROIDPLUGIN_HOST, result.signal)
        assertEquals(listOf(1, 1, 1, 1, 1), result.gaps)
        assertEquals(3, result.engineRootGaps)
        assertEquals(ModuleSignal.NO_ENGINE_OBSERVED, interpretSources(input, ModuleRules(2, emptyMap()))?.signal)
        assertEquals(result, interpretSources(input, rules))
        assertEquals(1, run(own, engine, engine, bridge).engines)
        assertEquals(result.signal, run(own, LinkedModule(marker, 2, false), LinkedModule("bridge.so", 2, false)).signal)
        assertFalse((result.toString() + result.project() + input.modules + input).contains(marker))
    }

    @Test fun legitimateAlternateSourcesAndAmbiguity() {
        for (result in listOf(
            run(own, engine), run(own, bridge, LinkedModule("plugin.so", 2, true)),
            run(own, engine, LinkedModule("bridge.so", 3, true)),
            run(own, engine, bridge, LinkedModule(marker, 3, true)),
            run(own, LinkedModule(marker, 1, true), LinkedModule("bridge.so", 1, true)),
            run(own, LinkedModule(marker, null, true), LinkedModule("bridge.so", null, true)),
            run(own, LinkedModule("x" + marker, 2, true), bridge),
            run(engine, bridge), run(own, *Array(5) { LinkedModule("other.so", 2, true) }),
        )) assertNotEquals(ModuleSignal.SUSPECTED_DROIDPLUGIN_HOST, result.signal)
        assertNull(interpretSources(SourceFacts(1, listOf(engine), setOf(1), 0), rules))
        assertNull(interpretSources(SourceFacts(1, listOf(own), setOf(1), 0, version = 2), rules))
        assertNull(interpretSources(SourceFacts(1, listOf(own), setOf(1), 0, bounded = false), rules))
    }

    @Test fun strictSummary() {
        val meta = run(own, engine, bridge).project()
        assertNotNull(sourceRows(meta, 2))
        assertFalse(sourceRows(meta, 2).toString().contains(marker))
        for (key in meta.keys) {
            assertNull(sourceRows(meta - key, 2))
            assertNull(sourceRows(meta + (key to marker), 2))
        }
        assertNull(sourceRows(meta, 1))
        assertNull(sourceRows(meta + ("cs.anchor" to "false"), 2))
        assertNull(sourceRows(meta + ("cs.origin" to "SAME"), 2))
        assertNull(sourceRows(meta + ("cs.rootGaps" to "3"), 2))
        assertNull(sourceRows(meta + ("cs.paired" to "false"), 2))
    }
}
