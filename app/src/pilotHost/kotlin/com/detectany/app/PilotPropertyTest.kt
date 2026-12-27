package com.detectany.app

import com.detectany.sdk.internal.Sample
import com.detectany.sdk.internal.properties

import com.detectany.core.model.*
import com.detectany.data.signature.*
import com.detectany.protocol.v1.*
import com.detectany.engine.PilotPlan
import org.junit.Assert.*
import org.junit.Test

class PilotPropertyTest : LegacyL1PropertyTest() {
    private val db = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db)
    private val keys = legacySlots("C3.target")
    private val bridge = requireNotNull(db.properties.single { it.id == "prop.riru_bridge" }.valueContains)
    private fun round() = PilotRound(PilotPlan.TARGET, PilotPlan.PAIR, PilotPlan.BOOT)
    private val input = ScanInput(ScanTier.L1, 35, 35, null, null)

    override fun analyze(map: Map<String, String>, fallback: Map<String, String?>): List<Finding> {
        val baseline = super.analyze(map, fallback)
        if (!keys.containsAll(map.keys)) return baseline // Enumeration is outside the quick plan.
        val calls = mutableListOf<String>()
        val capture = PropertyCapture(db.properties) { key ->
            val value = if (calls.size < keys.size) map[key] else fallback[key]
            calls.add(key)
            Sample.of(value)
        }
        val result = capture.collect(input)
        assertEquals(CollectorResult.Status.OK, result.status)
        assertEquals(baseline, result.findings)
        assertEquals(keys + keys.drop(5).filterNot(map::containsKey) + keys.first(), calls)
        capture.consume { first, extra, recheck ->
            assertEquals(keys.map { map[it] }, first.map { it.value })
            assertEquals(fallback[keys.first()], recheck.value)
            for ((target, sample) in extra) assertEquals(fallback[keys[target-1]], sample.value)
            val round = round()
            val blocks = round.properties(first, extra, recheck, bridge)
            val facts = round.admit(*blocks.reversed().toTypedArray())
            assertTrue(facts.items.none { it.status.name == "INVALID" })
            val decision = evaluate(facts)
            val refs = propertyRefs(baseline, first, extra, recheck)
            assertEquals(emptySet<String>(), differences(facts, baseline, decision, refs))
        }
        assertEquals(0, capture.count)
        return baseline
    }

    @Test fun failureIsNotNullOrTruncation() {
        var n = 0
        val capture = PropertyCapture(db.properties) {
            when (++n) {
                1 -> Sample.of("green")
                6 -> Sample.of("x", Completeness.TRUNCATED)
                18 -> error("fixture")
                else -> Sample.of("")
            }
        }
        assertEquals(CollectorResult.Status.OK, capture.collect(input).status)
        capture.consume { first, extra, second ->
            assertTrue(extra.isEmpty())
            assertEquals(Completeness.TRUNCATED, first[5].completeness)
            assertEquals(Reading.READ_FAILED, second.state)
            val round = round()
            val blocks = round.properties(first, extra, second, bridge)
            val facts = round.admit(*blocks.toTypedArray())
            assertTrue(facts.items.none { it.status.name == "INVALID" })
            assertTrue(evaluate(facts).evidence.none { it.id == "prop.verified_boot_lie" })
        }
        assertEquals(18, n)
    }

    @Test fun onlyExecutedNullFallsBack() {
        val first = List(17) { i -> Sample.of(when (i) {
            0 -> "green"
            2 -> "fixture"
            in 5..16 -> "release-keys"
            else -> null
        }) }
        val round = round()
        for (value in listOf("green", "orange", "", null)) {
            val blocks = round.properties(first, emptyMap(), Sample.of(value), bridge)
            val expected = if (value == "green" || value == null) 50 else 10
            assertEquals(expected, evaluate(round.admit(*blocks.toTypedArray())).score)
            assertEquals(10, evaluate(round.admit(*blocks.take(2).toTypedArray())).score)
        }
        val partial = round.properties(first, emptyMap(), Sample.of("green", Completeness.TRUNCATED), bridge)
        assertEquals(10, evaluate(round.admit(*partial.toTypedArray())).score)
    }
}
