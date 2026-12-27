package com.detectany.collectors.props

import com.detectany.core.model.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Property values and storage metadata. */
class PropertyAnalyzerTest {
    @Test fun fullViewCapturesSupplementalReadsWithoutRepeatingEnumeration() {
        var scans = 0
        val calls = mutableListOf<String>()
        val source = PropertyCollector(
            props = { scans++; mapOf("ro.zygisk.fixture" to "x", "ro.build.tags" to "test-keys") },
            areaScanner = { listOf("red", "red", "blue").map { PropertyCollector.PropertyAreaFile(it, 0, true, null) } },
            signatureEntries = emptyList(),
            directReader = { calls.add(it); if (it == "ro.boot.verifiedbootstate") "green" else "y" },
        ).observeFull(emptyList())
        val result = source.collect(ScanInput(ScanTier.L2, 35, 35, null, null))
        val facts = checkNotNull(source.observation)
        assertEquals(1, scans)
        assertEquals(12, calls.size)
        assertEquals(listOf(2, 2, 6), facts.areas)
        assertEquals(2, facts.relations[2])
        assertTrue(facts.residue && facts.testKeys && facts.boot == 1)
        assertTrue(result.findings.any { it.ruleId == "prop.verified_boot_lie" })
    }


    @Test fun bootMismatchAndDenylistCanShareOneResidualProperty() {
        // APR-FR-006. Two reported rules do not imply two independent sources.
        val key = "ro.zygisk.denylists"
        val residual = SignatureEntries.PropertyEntry("prop.zygisk_denylists", key, "zygisknext",
            Confidence.B, Finding.Category.ROOT_USERSPACE)
        fun rules(boot: String, vararg keys: String) = PropertyAnalyzer.analyze(
            keys.associateWith { "fixture" } + ("ro.boot.verifiedbootstate" to boot), listOf(residual),
        ).map { it.ruleId }.toSet()
        assertEquals(setOf(residual.id, "prop.verified_boot_lie"), rules("green", key))
        assertEquals(emptySet(), rules("green"))
        assertEquals(setOf(residual.id), rules("orange", key))
        assertEquals(setOf("prop.verified_boot_lie"), rules("green", "ro.zygisk.example"))
    }

    @Test fun exactEligibilityStaysWithTheActualObservation() {
        val key = "ro.example.version"
        val entry = SignatureEntries.PropertyEntry("prop.example", key, null, Confidence.B, Finding.Category.ROOT_USERSPACE)
        fun collect(vararg keys: String, entries: List<SignatureEntries.PropertyEntry> = listOf(entry)) = PropertyCollector(
            props = { keys.associateWith { "version" } }, areaScanner = { emptyList() }, signatureEntries = entries,
        ).collect(ScanInput(ScanTier.L2, 35, 35, null, null))
        val similar = "$key.extra"
        for (result in listOf(collect(similar), collect(similar, key))) {
            assertEquals(similar, result.findings.single().raw["key"])
            assertTrue("root.0" !in result.meta)
        }
        assertEquals(entry.id, collect(key, similar).meta["root.0"])
        val ambiguous = collect(key, entries = listOf(entry, entry.copy(keyPrefix = "other.fixture")))
        assertEquals(entry.id, ambiguous.findings.single().ruleId)
        assertTrue("root.0" !in ambiguous.meta)
    }

    @Test
    fun detectsInitSvcMagiskFamily() {
        val map = mapOf("ro.build.fingerprint" to "google/x", "init.svc.magiskd" to "running")
        val findings = PropertyAnalyzer.analyze(map, defaultPropertyEntries())
        val f = findings.first { it.ruleId == "prop.init_svc_magisk" }
        assertTrue(f.detail.contains("init.svc.magiskd"))
    }

    @Test
    fun detectsDebuggableAndTestKeys() {
        val map = mapOf("ro.debuggable" to "1", "ro.build.tags" to "release-keys")
        val findings = PropertyAnalyzer.analyze(map, emptyList())
        assertEquals(1, findings.size)
        assertEquals("prop.debuggable", findings[0].ruleId)

        val map2 = mapOf("ro.build.tags" to "test-keys")
        assertEquals("prop.test_keys", PropertyAnalyzer.analyze(map2, emptyList()).single().ruleId)
    }

    @Test
    fun cleanEnvironmentNoFindings() {
        val map = mapOf("ro.build.tags" to "release-keys", "ro.debuggable" to "0", "ro.build.fingerprint" to "google/pixel")
        assertEquals(0, PropertyAnalyzer.analyze(map, defaultPropertyEntries()).size)
    }

    @Test
    fun propertyAreaAnomalyDetected() {
        val files = listOf(
            PropertyCollector.PropertyAreaFile("uobject_r0-1234", 112L, readable = true, ownerUid = null),
            PropertyCollector.PropertyAreaFile("uobject_r0-5678", 0L, readable = true, ownerUid = null),     // Storage gap.
            PropertyCollector.PropertyAreaFile("uobject_r0-abcd", 96L, readable = false, ownerUid = null),   // Unavailable storage.
        )
        val findings = PropertyAnalyzer.analyzeArea(files)
        assertEquals(2, findings.size)
        assertTrue(findings.all { it.category == com.detectany.core.model.Finding.Category.ANTI_DETECT_PRESENT })
    }
}
