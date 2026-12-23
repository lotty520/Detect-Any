package com.detectany.identity

import kotlin.test.*
import com.detectany.identity.ReplayFixture as F

class InterpretationTest {
    @Test fun replayAndScope() {
        assertEquals(F.expected, F.replay())
        val rules = Rules(2, setOf(F.marker))
        for (b in listOf(Baseline(1, 41, "demo", setOf(F.marker)), Baseline(2, 42, "other", setOf(F.marker)))) {
            val result = interpret(F.facts(), rules, b)
            assertEquals(Reference.MISMATCH, result.baseline)
            assertEquals(Verdict.UNKNOWN, result.loader.verdict)
        }
        val wrapper = ManifestFacts(Read.of("demo"), ReadState.VALUE,
            listOf(Declaration("demo.Shortcut", "demo:ui", "demo.FactoryProxy")), emptySet())
        val result = interpret(F.facts(declaration = wrapper), rules, Baseline(1, 42, "demo", emptySet()))
        assertEquals(Verdict.UNKNOWN, result.component.verdict)
        assertEquals(Verdict.UNKNOWN, result.loader.verdict)
    }

    @Test fun denyInvalidGraphsAndVersions() {
        fun invalid(f: RuntimeFacts, r: Rules = Rules()) {
            val result = interpret(f, r)
            assertTrue(result.features.isEmpty())
            assertFalse(result.complete)
            assertEquals("UNKNOWN", result.summary)
            assertNull(review(result.project(2), 2))
        }
        invalid(F.facts(major = 2))
        invalid(F.facts(), Rules(format = 2))
        invalid(F.facts(tier = 0))
        invalid(F.facts(LoaderGraph(F.roots - Role.SDK, F.nodes)))
        invalid(F.facts(LoaderGraph(F.roots, F.nodes + F.nodes.last())))
        invalid(F.facts(LoaderGraph(F.roots, F.nodes.dropLast(1))))
        invalid(F.facts(process = Read.of("")))
        assertEquals("1.1", interpret(F.facts(minor = 1), Rules()).protocol)
        val sorted = interpret(F.facts(), Rules())
        val reversed = LoaderGraph(F.roots.entries.reversed().associate { it.toPair() }, F.nodes.reversed())
        assertEquals(sorted, interpret(F.facts(reversed), Rules()))
        assertEquals(Relation.DIFFERENT, sorted.features[1].system)
        assertEquals(Origin.PLATFORM, sorted.features[1].origin)
    }

    @Test fun partialInputsConflictsAndPrivacy() {
        val result = interpret(F.facts(process = Read.of("unknown")), Rules())
        assertEquals(Verdict.DIFF, result.process.verdict)
        assertEquals(Verdict.CONFLICT, result.component.verdict)
        assertFalse(result.complete)
        assertEquals("DIFFERENCE", result.summary)
        val meta = result.project(2)
        assertNotNull(review(meta, 2))
        assertFalse((meta.toString() + result + F.facts() + F.nodes + Rules()).contains(F.marker))
        for (key in meta.keys) {
            assertNull(review(meta - key, 2))
            assertNull(review(meta + (key to F.marker), 2))
        }
        assertNull(review(meta + ("ri.coverage" to "COMPLETE"), 2))
        assertNull(review(meta + ("ri.nodes" to "33"), 2))
        assertNull(review(meta + ("ri.summary" to "UNKNOWN"), 2))
        assertNull(review(meta, 3))
        val partial = ManifestFacts(Read.of("demo"), ReadState.TRUNCATED, emptyList(), emptySet())
        assertEquals(Verdict.UNKNOWN, interpret(F.facts(declaration = partial), Rules()).process.verdict)
        assertEquals(Coverage.PARTIAL, interpret(F.facts(process = Read.missing(ReadState.DENIED)), Rules()).process.coverage)
    }

    @Test fun boundedValuesAndCopies() {
        val budget = FactBudget()
        assertEquals(ReadState.ERROR, budget.text("").state)
        assertEquals(ReadState.ABSENT, budget.text(null).state)
        assertEquals(ReadState.TRUNCATED, budget.text("x".repeat(4097)).state)
        repeat(16) { assertEquals(ReadState.VALUE, budget.text("x".repeat(4096)).state) }
        assertEquals(ReadState.TRUNCATED, budget.text("a").state)
        val list = F.nodes.toMutableList()
        val graph = LoaderGraph(F.roots, list)
        list.clear()
        assertEquals(3, graph.nodes.size)
        assertFailsWith<IllegalArgumentException> { Read.missing(ReadState.VALUE) }
    }
}
