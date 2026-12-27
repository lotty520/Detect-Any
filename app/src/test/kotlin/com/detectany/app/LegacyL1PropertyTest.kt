package com.detectany.app

import com.detectany.collectors.props.PropertyAnalyzer
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import org.junit.Assert.*
import org.junit.Test

/** COL-FR-003 / ENG-FR-004. Only synthetic initial maps and controlled fallback reads. */
open class LegacyL1PropertyTest {
    private val entries = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db).properties
    private val signatures = entries.filterNot { it.keyPrefix.startsWith("init.svc.") }
    private val boot = legacySlots("C3.recheck").single()
    private val pairIds = legacySlots("C3.pair")
    private val targets = legacySlots("C3.target")
    private val pairs = targets.takeLast(pairIds.size * 2).chunked(2)
    private val initial = pairs.flatten().associateWith { "release-keys" }
    private val residue = signatures.single { it.id == "prop.zygisk_denylists" }

    protected open fun analyze(
        map: Map<String, String>,
        fallback: Map<String, String?> = emptyMap(),
    ): List<Finding> {
        val calls = mutableListOf<String>()
        val original = map.toMap()
        val findings = PropertyAnalyzer.analyze(map, entries) { key ->
            calls += key
            fallback[key]
        }
        assertEquals(pairs.flatten().filterNot(map::containsKey) + boot, calls)
        assertEquals(original, map)
        return findings
    }

    @Test fun reviewedTargetsAndBranches() {
        val tested = mutableSetOf<String>()
        assertEquals(targets, listOf(boot) + signatures.map { it.keyPrefix } + pairs.flatten())
        assertFalse(targets.any { it.startsWith("init.svc.") || it == "ro.debuggable" })

        fun expect(branch: String, rows: List<Finding>, vararg rules: String) {
            assertEquals(branch, rules.toList(), rows.map { it.ruleId })
            tested.add(branch)
        }

        for (entry in signatures) {
            val value = entry.valueContains?.let { "prefix-${it}-suffix" } ?: "fixture"
            val exact = analyze(initial + (entry.keyPrefix to value))
            expect("exact-hit", exact, entry.id)
            assertEquals(entry.keyPrefix, exact.single().raw["key"])
            assertEquals(entry.confidence, exact.single().confidence)
            expect("missing", analyze(initial))
            val empty = analyze(initial + (entry.keyPrefix to ""))
            if (entry.valueContains == null) {
                expect("empty", empty, entry.id)
            } else {
                expect("empty", empty)
                expect("contains-hit", exact, entry.id)
                expect("contains-miss", analyze(initial + (entry.keyPrefix to "0")))
            }
        }

        for ((i, pair) in pairs.withIndex()) {
            val (left, right) = pair
            val id = pairIds[i]
            val different = analyze(initial + (right to "different"))
            expect("same", analyze(initial))
            expect("different", different, id)
            assertEquals(Confidence.C, different.single().confidence)
            expect("fallback-left", analyze(initial - left, mapOf(left to "different")), id)
            expect("fallback-right", analyze(initial - right, mapOf(right to "different")), id)
            val neither = initial - left - right
            expect("fallback-both", analyze(neither, mapOf(left to "a", right to "b")), id)
            for (side in pair) {
                expect("empty-side", analyze(initial + (side to ""), mapOf(side to "different")))
                expect("unavailable-side", analyze(initial - side))
            }
        }

        val withBoot = initial + (boot to "green")
        val withResidue = withBoot + (residue.keyPrefix to "")
        val lie = "prop.verified_boot_lie"
        expect("residue-absent", analyze(withBoot))
        expect("residue-present", analyze(withResidue), residue.id, lie)
        val other = signatures.single { it.id == "prop.magisk_version" }
        expect("residue-present", analyze(withBoot + (other.keyPrefix to "fixture")), other.id, lie)
        val unrelated = signatures.single { it.id == "prop.kcmdline_loaded" }
        expect("residue-absent", analyze(withBoot + (unrelated.keyPrefix to "fixture")), unrelated.id)
        expect("boot-green", analyze(withResidue + (boot to "orange"), mapOf(boot to "green")), residue.id, lie)
        expect("boot-other", analyze(withResidue, mapOf(boot to "orange")), residue.id)
        expect("boot-null", analyze(withResidue, mapOf(boot to null)), residue.id, lie)
        expect("boot-empty", analyze(withResidue, mapOf(boot to "")), residue.id)
        val tags = pairs[pairIds.indexOf("prop.build_pair.tags")]
        val testKeys = tags.associateWith { "test-keys" }
        expect("tags-test", analyze(initial + testKeys), "prop.test_keys")
        expect("tags-release", analyze(initial))
        // A supplemental read only supplies the pair, never the independent predicate.
        assertTrue(analyze(initial - tags.toSet(), testKeys).isEmpty())
        assertEquals(legacySlots("C3.branch").toSet(), tested)
    }

    @Test fun aValueOnAnotherCandidateCannotSatisfyTheCondition() {
        val entry = signatures.single { it.valueContains != null }
        val prefix = entry.keyPrefix
        val match = requireNotNull(entry.valueContains)
        val unrelated = linkedMapOf(prefix to "0", "unrelated.fixture" to match)
        assertTrue(analyze(initial + unrelated).isEmpty())
        val candidates = unrelated + linkedMapOf("$prefix.first" to match, "$prefix.next" to match)
        val finding = analyze(initial + candidates).single()
        assertEquals(entry.id, finding.ruleId)
        assertEquals("$prefix.first", finding.raw["key"])
    }

    @Test fun copyingToASmallerBufferCanHideARealDifference() {
        // ASCII fixture: the initial 256-byte native buffer fits, a 92-byte destination does not.
        val (left, right) = pairs.first()
        val prefix = "x".repeat(91)
        val complete = initial + mapOf(left to "${prefix}a", right to "${prefix}b")
        assertEquals(pairIds.first(), analyze(complete).single().ruleId)
        val copied = complete.mapValues { (_, value) -> value.take(91) }
        assertTrue(analyze(copied).isEmpty())
        assertEquals(analyze(initial + mapOf(left to prefix, right to prefix)), analyze(copied))
    }
}
