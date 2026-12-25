package com.detectany.collectors.props

import com.detectany.core.model.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Property values and storage metadata. */
class PropertyAnalyzerTest {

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
        fun collect(vararg keys: String) = PropertyCollector(
            props = { keys.associateWith { "version" } }, areaScanner = { emptyList() }, signatureEntries = listOf(entry),
        ).collect(ScanInput(ScanTier.L2, 35, 35, null, null))
        val similar = "$key.extra"
        for (result in listOf(collect(similar), collect(similar, key))) {
            assertEquals(similar, result.findings.single().raw["key"])
            assertTrue("root.0" !in result.meta)
        }
        assertEquals(entry.id, collect(key, similar).meta["root.0"])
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
