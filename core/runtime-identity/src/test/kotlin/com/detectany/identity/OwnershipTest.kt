package com.detectany.identity

import kotlin.test.*
import com.detectany.identity.ReplayFixture as F

class OwnershipTest {
    private val other = "example.MarkerQ73Shell"
    private fun checkCase(
        process: String = "demo:ui", op: String = "demo", attribution: String = op,
        top: Read<String> = Read.of("demo"), base: String = "demo",
        page: String = "demo", component: String = "demo.Activity",
    ): Interpretation {
        val f = F.facts()
        val source = OwnershipFacts(Read.of("demo"), Read.of(page), Read.of(process), Read.of(op),
            Read.of(attribution), top, Read.of(base), Read.of("demo.Activity"),
            UidRefs(Read.of(1), Read.of(1), Read.of(1), Read.of(1)))
        val input = RuntimeFacts(f.api, f.tier, f.graph, f.process, Read.of(component), f.component,
            f.manifest, f.module, minor = 1, ownership = source)
        val result = interpret(input, Rules(3))
        val meta = result.project(2)
        val rows = assertNotNull(review(meta, 2))
        assertFalse((result.toString() + meta + rows + source).contains("MarkerQ73"))
        assertEquals(result.ownership?.result?.name, rows["Proxy hosting"])
        return result
    }

    @Test fun corroboratedForeignTask() {
        val result = checkCase(other + ":worker", top = Read.of(other), base = other)
        assertEquals(Hosting.SUSPECTED_PROXY, result.ownership?.result)
        assertEquals("DIFFERENCE", result.summary)
        assertEquals(Hosting.SUSPECTED_PROXY, checkCase(op = other, top = Read.of(other)).ownership?.result)
        val meta = result.project(2)
        for (key in meta.keys.filter { it.startsWith("ri.") }) {
            assertNull(review(meta - key, 2))
            assertNull(review(meta + (key to other), 2))
        }
        assertNull(review(meta + ("ri.top" to "SELF"), 2))
        assertNull(review(meta + ("ri.hosting" to "ALIGNED"), 2))
        assertNull(review(meta + ("ri.taskState" to "CHANGED"), 2))
    }

    @Test fun aliasLegalProcessAndPluginDoNotProveHosting() {
        assertEquals(Hosting.ALIGNED, checkCase(base = other).ownership?.result)
        assertEquals(LoaderKind.CUSTOM, checkCase().ownership?.loader)
        assertEquals(Hosting.UNATTRIBUTED, checkCase(op = other).ownership?.result)
        assertEquals(Hosting.UNATTRIBUTED, checkCase(top = Read.of(other)).ownership?.result)
        assertEquals(Hosting.CONFLICT, checkCase(op = "unknown", top = Read.of(other)).ownership?.result)
        assertEquals(Hosting.CONFLICT, checkCase(op = other, attribution = "demo").ownership?.result)
        assertEquals(Hosting.LIMITED, checkCase(op = other, top = Read.of(other), page = other).ownership?.result)
        assertEquals(Hosting.LIMITED, checkCase(op = other, top = Read.of(other), component = "factory").ownership?.result)
        for (state in listOf(ReadState.CHANGED, ReadState.DENIED, ReadState.TIMEOUT, ReadState.UNSUPPORTED)) {
            assertEquals(Hosting.LIMITED, checkCase(top = Read.missing(state)).ownership?.result)
        }
        assertNull(interpret(F.facts(), Rules()).ownership)
    }
}
