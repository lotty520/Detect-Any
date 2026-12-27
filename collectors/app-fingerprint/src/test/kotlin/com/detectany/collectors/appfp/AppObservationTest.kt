package com.detectany.collectors.appfp

import com.detectany.collectors.appfp.AppFingerprintCollector.PackageHit
import com.detectany.collectors.appfp.AppFingerprintCollector.State
import com.detectany.core.model.*
import kotlin.test.*

class AppObservationTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val target = SignatureEntries.AppEntry("app.fixture", listOf("hidden", "visible", "later"),
        listOf("aa".repeat(32)), listOf("needle"), "fixture", Confidence.A, Finding.Category.HOOK)

    @Test fun firstVisibleAndPinPriorityUseExistingReads() {
        val entries = listOf(target, target.copy(id = "content", packageNames = listOf("other"), certPins = emptyList()),
            target.copy(id = "unknown", packageNames = listOf("unknown")))
        val calls = mutableListOf<String>()
        val source = AppFingerprintCollector({ name ->
            calls.add(name)
            when (name) {
                "hidden" -> PackageHit(false, null, null)
                "unknown" -> null
                else -> PackageHit(true, "AA".repeat(32), "/fixture")
            }
        }, { path, _ -> calls.add(path); emptySet() }, entries)
        val legacy = source.collect(input)
        calls.clear()
        val round = source.observeOnce(entries)
        assertEquals(legacy, round.collect(input))
        assertEquals(listOf(Confidence.B, Confidence.C), legacy.findings.map { it.confidence })
        assertEquals(listOf(AppRelation.PIN_EQUAL, AppRelation.CONTENT_UNCONFIRMED, AppRelation.NOT_OBSERVED),
            round.observation?.relations)
        val sample = round.observation
        assertEquals(CollectorResult.Status.BLOCKED, round.collect(input).status)
        assertSame(sample, round.observation)
        assertEquals(listOf("hidden", "visible", "other", "/fixture", "unknown"), calls)
    }

    @Test fun failureDiscardsPartialEvidence() {
        val entries = listOf(target, target.copy(id = "bad", packageNames = listOf("bad")))
        val round = AppFingerprintCollector(packageQuery = {
            if (it == "bad") throw SecurityException("fixture")
            PackageHit(true, target.certPins.single(), null)
        }, entries = entries).observeOnce(entries)
        val result = round.collect(input)
        assertEquals(CollectorResult.Status.BLOCKED, result.status)
        assertTrue(result.findings.isEmpty())
        assertEquals(State.FAILED, round.observation?.state)
        assertTrue(assertNotNull(round.observation).relations.isEmpty())
    }

    @Test fun emptyAndOversizedProfiles() {
        var queries = 0
        val empty = AppFingerprintCollector(packageQuery = { queries++; null }).observeOnce(emptyList())
        empty.collect(input)
        assertEquals(State.UNCONFIGURED, empty.observation?.state)
        assertEquals(0, queries)
        val all = List(65) { target.copy(id = "fixture.$it") }
        val source = AppFingerprintCollector(entries = all)
        assertFailsWith<IllegalArgumentException> { source.observeOnce(all) }
        assertEquals(CollectorResult.Status.OK, source.collect(input).status)
        val limit = all.take(64)
        val round = AppFingerprintCollector(entries = limit).observeOnce(limit)
        round.collect(input)
        assertEquals(64, round.observation?.relations?.size)
    }

    @Test fun changedTargetOrWrongTierDoesNotPublish() {
        val names = mutableListOf("one")
        val entries = listOf(target.copy(packageNames = names))
        val source = AppFingerprintCollector(entries = entries)
        val round = source.observeOnce(entries)
        names.add("two")
        assertEquals(CollectorResult.Status.OK, round.collect(input).status)
        assertNull(round.observation)
        val quick = source.observeOnce(entries)
        quick.collect(input.copy(tier = ScanTier.L1))
        assertNull(quick.observation)
    }
}
