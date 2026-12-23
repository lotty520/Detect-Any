package com.detectany.collectors.virtualenv

import com.detectany.identity.*
import kotlin.test.*

class RuntimeCaptureTest {
    class UnknownMarkerQ73 : ClassLoader()
    class Node(var next: Node? = null) {
        override fun toString(): String = error("never stringify a loader")
    }

    private fun graph(first: Node, second: Node = first, parent: (Node) -> Node? = { it.next }) =
        readGraph(FactBudget(), { Read.of(if (it == Role.PAGE_CLASS) second else first) },
            { "fake.Module" }, parent, { it })

    private fun facts(g: LoaderGraph, m: Read<ModuleFacts> = Read.missing(ReadState.NOT_APPLICABLE)) =
        RuntimeFacts(33, 2, g, Read.of("demo"), Read.of("page"), Read.of("page"),
            ManifestFacts(Read.of("demo"), ReadState.VALUE, listOf(Declaration("page", "demo")), emptySet()), m)

    @Test fun actualCustomClassNeverFiltered() {
        val loader = UnknownMarkerQ73()
        val platform = loader.javaClass.classLoader
        val graph = readGraph<ClassLoader>(FactBudget(), { role ->
            Read.of(if (role == Role.PLATFORM) platform.parent else loader)
        }, { it.javaClass.name }, { it.parent }, { it.javaClass.classLoader })
        val input = facts(graph)
        val raw = UnknownMarkerQ73::class.java.name
        assertEquals(raw, graph.nodes.first().implementationClassName.value)
        assertEquals(Origin.NON_PLATFORM, interpret(input, Rules()).features.first().origin)
        assertEquals(Feature.EXTENSION, interpret(input, Rules(2, setOf(raw))).features.first().feature)
        assertFalse(interpret(input, Rules()).project(2).toString().contains("MarkerQ73"))
    }

    @Test fun rootsAndCycleLimits() {
        val shared = Node()
        val g = graph(Node(shared), Node(shared))
        assertEquals(3, g.nodes.size)
        assertEquals(2, g.withoutPage().nodes.size)
        assertEquals(ReadState.CHANGED, g.withoutPage().roots.getValue(Role.PAGE_CLASS).state)
        assertEquals(1, g.nodes.first().definedByRef.value)
        assertEquals(ReadState.ABSENT, g.nodes.last().parentRef.state)
        shared.next = shared
        assertEquals(ReadState.CYCLE, graph(shared).nodes.single().parentRef.state)
        val denied = graph(shared) { throw SecurityException("MarkerQ73") }
        assertEquals(ReadState.DENIED, denied.nodes.first().parentRef.state)
        assertEquals(Coverage.PARTIAL, interpret(facts(denied), Rules()).loader.coverage)
        assertEquals(ReadState.ERROR, graph(shared) { error("MarkerQ73") }.nodes.single().parentRef.state)
        val chain = graph(Node()) { Node() }
        assertEquals(8, chain.nodes.size)
        assertEquals(ReadState.TRUNCATED, chain.nodes.last().parentRef.state)
        val capped = readGraph(FactBudget(), { Read.of(Node()) }, { "type" }, { Node() }, { Node() })
        assertEquals(32, capped.nodes.size)
        assertEquals(7, capped.roots.values.map { it.value }.distinct().size)
    }

    @Test fun oldApiAndPartialDeclarations() {
        for (api in 24..27) assertEquals(ReadState.UNSUPPORTED, currentProcess(api, FactBudget()) { error("no") }.state)
        assertEquals(ReadState.DENIED, currentProcess(28, FactBudget()) { throw SecurityException() }.state)
        val d = declarations(Read.of("demo"), FactBudget(), 260, 260) { Declaration("Page" + it, "demo") }
        assertEquals(256, d.activities.size)
        assertEquals(ReadState.TRUNCATED, d.status)
        val denied = declarations(Read.of("demo"), FactBudget(), 3, 2) {
            if (it == 0) throw SecurityException()
            Declaration("Page", "demo:private")
        }
        assertEquals(ReadState.DENIED, denied.status)
        assertEquals(1, denied.activities.size)
        assertTrue("demo:private" in denied.otherProcesses)
        val input = facts(graph(Node())).discardPage()
        val result = interpret(input, Rules())
        assertEquals(Verdict.MATCH, result.process.verdict)
        assertEquals(Coverage.UNAVAILABLE, result.component.coverage)
        assertTrue(result.features.isNotEmpty())
    }

    @Test fun independentFailuresAndLateResult() {
        val input = facts(graph(Node()))
        fun checkFailure(code: String, block: () -> Map<String, String>) =
            assertEquals(mapOf("ri.failure" to code), block())
        checkFailure("CAPTURE_FAILED") { runIdentity({ false }, { error("MarkerQ73") }, { error("never") }) }
        checkFailure("ENGINE_FAILED") { runIdentity({ false }, { input }, { error("MarkerQ73") }) }
        var late = false
        checkFailure("TIMEOUT") {
            runIdentity({ late }, { input }, { late = true; interpret(it, Rules()) })
        }
        checkFailure("TIMEOUT") { runIdentity({ true }, { error("never") }, { error("never") }) }
    }

    @Test fun layoutExactOnly() {
        val base = "/fixture/base.apk"
        val split = "/fixture/one.apk"
        val lib = "libdetectany_native.so"
        val suffix = "!/lib/arm64-v8a/" + lib
        fun outcome(path: String?, splits: Array<String> = arrayOf(split)): Part {
            val module = ModuleReader.collect(Read.of(path), base, splits, "/fixture/lib", FactBudget())
            assertFalse(module.value?.entry?.value.orEmpty().contains("fixture"))
            return interpret(facts(graph(Node()), module), Rules()).native
        }
        assertEquals(Reason.BASE, outcome(base + suffix).reason)
        assertEquals(Reason.SPLIT, outcome(split + suffix).reason)
        assertEquals(Reason.EXTRACTED, outcome("/fixture/lib/" + lib).reason)
        for (path in listOf(null, "/old/base.apk" + suffix, base + "2" + suffix,
            base + suffix + ".other", "/fixture/lib2/" + lib, "/fixture/../lib/" + lib)) {
            assertEquals(Verdict.UNKNOWN, outcome(path).verdict)
        }
        assertEquals(Coverage.PARTIAL, outcome(base + suffix, Array(65) { split }).coverage)
    }
}
