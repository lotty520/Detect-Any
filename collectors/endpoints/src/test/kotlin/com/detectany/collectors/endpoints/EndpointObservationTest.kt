package com.detectany.collectors.endpoints

import com.detectany.collectors.endpoints.EndpointCollector.Relation
import com.detectany.collectors.endpoints.EndpointCollector.Table
import com.detectany.core.model.CollectorResult.Status
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.PathState
import kotlin.test.*

class EndpointObservationTest {
    private val targets = listOf("one", "two", "three", "four", "/a", "/b", "/c")
        .map { defaultSocketEntries().first().copy(id = "fixture.$it", name = it) }
    private fun input(api: Int) = ScanInput(ScanTier.L2, api, 35, null, null)

    @Test fun readsOnceInOrderAndPreservesLegacyOutput() {
        val reads = mutableListOf<String>()
        val source = EndpointCollector(unixReader = {
            reads.add("table")
            listOf("header", "short") + listOf("@one", "@one", "one", "two", "/x/three", "fourth", "/a")
                .map { "0 0 0 0 0 0 0 $it" }
        }, entries = targets, fileState = {
            reads.add(it)
            when (it) {
                "/a" -> PathState.PRESENT
                "/b" -> PathState.ABSENT
                else -> throw SecurityException()
            }
        })
        val before = source.collect(input(28))
        reads.clear()
        val round = source.observeOnce(targets)
        assertEquals(before, round.collect(input(28)))
        assertEquals(Status.OK, before.status)
        assertEquals(5, before.findings.size)
        assertEquals("@one", before.findings.first().raw["hit"])
        val facts = assertNotNull(round.observation)
        assertEquals(Table.READ, facts.table)
        assertEquals(listOf(Relation.ABSTRACT, Relation.EXACT, Relation.SUFFIX, Relation.NONE,
            Relation.EXACT, Relation.NONE, Relation.NONE), facts.relations)
        assertEquals(listOf(PathState.PRESENT, PathState.ABSENT, PathState.INACCESSIBLE), facts.files)
        assertEquals(Status.BLOCKED, round.collect(input(35)).status)
        assertSame(facts, round.observation)
        assertEquals(listOf("table", "/a", "/b", "/c"), reads)
    }

    @Test fun tableFailureAndPlatformGateKeepIndependentFiles() {
        for (api in listOf(28, 29, 35)) {
            var reads = 0
            val round = EndpointCollector(unixReader = { reads++; throw SecurityException() },
                entries = targets, fileState = { if (it == "/a") throw SecurityException() else PathState.PRESENT })
                .observeOnce(targets)
            val result = round.collect(input(api))
            val facts = assertNotNull(round.observation)
            assertEquals(if (api == 28) 1 else 0, reads)
            assertEquals(if (api == 28) Table.READ_FAILED else Table.RESTRICTED, facts.table)
            assertTrue(facts.relations.isEmpty())
            assertEquals(Status.DEGRADED, result.status)
            assertEquals(listOf("fixture./b", "fixture./c"), result.findings.map { it.ruleId })
            assertEquals(3, facts.files.size)
        }
    }

    @Test fun rejectUnboundAndOversizedProfilesWithoutAffectingLocalScan() {
        val full = List(32) { targets.first().copy(id = "fixture.$it") }
        val source = EndpointCollector(unixReader = { emptyList() }, entries = full)
        assertFailsWith<IllegalArgumentException> { source.observeOnce(full.reversed()) }
        val round = source.observeOnce(full)
        round.collect(input(28))
        assertEquals(32, round.observation?.relations?.size)
        val overflow = full + targets.first()
        val other = EndpointCollector(unixReader = { emptyList() }, entries = overflow)
        assertFailsWith<IllegalArgumentException> { other.observeOnce(overflow) }
        assertEquals(Status.OK, other.collect(input(28)).status)
        val quick = source.observeOnce(full)
        quick.collect(input(28).copy(tier = ScanTier.L1))
        assertNull(quick.observation)
    }
}
