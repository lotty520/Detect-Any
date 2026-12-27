package com.detectany.app

import com.detectany.collectors.props.PropertyAnalyzer
import com.detectany.core.model.Confidence
import com.detectany.core.rules.BundledRuleSet
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Offline fixture only. Never export a live device's properties, paths or local lists. */
class LegacyL1ScopeTest {
    private val approved = requireNotNull(javaClass.getResourceAsStream("/legacy-l1.scope"))
        .bufferedReader().use { it.readLines() }

    private fun compare(expected: List<String>, actual: List<String>) {
        for (prefix in listOf("C1.target", "C3.target", "C1.branch", "C3.branch", "compare", "revision")) {
            val names = expected.filter { it.startsWith("$prefix ") }
                .flatMap { it.substringAfter(' ').split(' ') }
            require(names.isNotEmpty() && names.none { it.isBlank() } && names.distinct().size == names.size)
        }
        require(expected == actual) { "Incomparable L1 snapshots or missing cases" }
    }

    @Test fun bundledScopeMatchesTheReviewedManifest() {
        val db = BundledSignatureDb.db
        val entries = LocalAppLists.EMPTY.collectorEntries(db)
        val bytes = requireNotNull(javaClass.getResourceAsStream("/com/detectany/signatures/bundled.json"))
            .use { it.readBytes() }
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

        // With an empty map the analyzer requests both sides of every pair, then boot.
        val calls = mutableListOf<String>()
        val pairs = PropertyAnalyzer.analyze(emptyMap(), emptyList()) { key ->
            calls.add(key)
            "fixture-${calls.size}"
        }
        val boot = calls.last()
        val keys = linkedSetOf(boot)
        entries.properties.map { it.keyPrefix }.filterNot { it.startsWith("init.svc.") }.forEach(keys::add)
        keys.addAll(calls.dropLast(1))
        assertEquals(2 * pairs.size + 1, calls.size)
        val scope = buildList {
            add("scope L1 signatures=${db.version} rules=${BundledRuleSet.ruleSet.version} lists=empty")
            add("database $digest")
            entries.paths.filter { it.confidence != Confidence.C }.forEach { add("C1.target ${it.id}") }
            keys.forEach { add("C3.target $it") }
            pairs.forEach { add("C3.pair ${it.ruleId}") }
            add("C3.recheck $boot")
        }
        // The remaining rows are required fixture cases, not claims of observed coverage.
        val cases = approved.dropWhile { !it.startsWith("C1.branch ") }
        compare(approved, scope + cases)
    }

    @Test fun incomparableScopesCannotPassByShrinkingTheDenominator() {
        compare(approved, approved)
        for (prefix in listOf("C1.target ", "C3.target ", "C1.branch ", "C3.branch ", "compare ", "revision ")) {
            val empty = approved.filterNot { it.startsWith(prefix) }
            assertThrows(IllegalArgumentException::class.java) { compare(empty, empty) }
        }
        for (i in approved.indices) {
            assertThrows(IllegalArgumentException::class.java) { compare(approved, approved.filterIndexed { j, _ -> i != j }) }
        }
        fun reject(lines: List<String>) {
            assertThrows(IllegalArgumentException::class.java) { compare(approved, lines) }
        }
        reject(approved.map { it.replace("signatures=${BundledSignatureDb.db.version}", "signatures=0") })
        reject(approved.map { it.replace("lists=empty", "lists=other") })
        reject(approved.map { it.replace("scope L1", "scope L2") })
        reject(approved.toMutableList().apply { java.util.Collections.swap(this, 2, 3) })
    }
}
