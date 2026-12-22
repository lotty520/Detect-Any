package com.detectany.core.engine

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Replay extended rules. */
class ExtendedRulesReplayTest {

    private fun f(ruleId: String, fw: String? = null, cat: Finding.Category = Finding.Category.ROOT_KERNEL, c: Confidence = Confidence.B) =
        Finding(ruleId, CollectorId.C8_BEHAVIOR, c, cat, fw, "replay", emptyMap())

    private val engine = RulesEngine(BundledRuleSet.ruleSet)

    @Test fun systemCaAndMountKeepBothIdsButShareOneWeight() {
        val mount = f("mount.system_ca_tmpfs", null, Finding.Category.NETWORK_MITM, Confidence.C)
            .copy(collector = CollectorId.C2_MOUNT)
        val ca = mount.copy(ruleId = "system_ca.example", framework = "example")
        fun score(vararg evidence: Finding) = ScoreModel().score(evidence.toList(), engine.evaluate(evidence.toList()))
        assertEquals(mapOf("NETWORK_MITM" to 5), score(mount).frameworkScores)
        val onlyCa = score(ca)
        assertEquals(mapOf("example" to 5), onlyCa.frameworkScores)
        for (both in listOf(score(mount, ca, ca), score(ca, mount, mount))) {
            assertEquals(onlyCa.frameworkScores, both.frameworkScores)
            assertEquals(onlyCa.riskScore, both.riskScore)
            assertEquals(setOf(mount.ruleId, ca.ruleId), both.evidenceVector.toSet())
            assertEquals(false, both.conclusive)
        }
        val unrelated = ca.copy(collector = CollectorId.C11_BEHAVIORAL)
        assertEquals(mapOf("NETWORK_MITM" to 5, "example" to 5), score(mount, unrelated).frameworkScores)
    }

    @Test
    fun lsppatchVectorViaRepackagedFindings() {
        // Repackaging evidence includes process mappings.
        val hits = engine.evaluate(
            listOf(
                f("selfguard.repackaged_signature", null, Finding.Category.REPACKAGED, Confidence.A),
                f("mem.known_path", "lsposed", Finding.Category.HOOK, Confidence.C),
            ),
        )
        assertTrue(hits.any { it.rule.id == "rule.repackaged" })
        assertTrue(hits.any { it.rule.id == "rule.lsposed" })
    }

    @Test
    fun genericAttestationEvidenceDoesNotIdentifyAProduct() {
        val findings = listOf("attest.keybox_revoked", "attest.cross.bootloader_lock_mismatch",
            "attest.cross.verified_boot_state", "attest.software_backed").map {
            f(it, null, Finding.Category.ATTESTATION_SPOOF)
        }
        val hit = engine.evaluate(findings).single()
        assertEquals("rule.attestation_integrity", hit.rule.id)
        assertEquals(null, hit.rule.framework)
        val scores = ScoreModel().score(findings, listOf(hit)).frameworkScores
        assertEquals(setOf("ATTESTATION_SPOOF"), scores.keys)
        val path = f("path.trickystore.dir", "trickystore", Finding.Category.ATTESTATION_SPOOF, Confidence.C)
        val hits = engine.evaluate(findings + path)
        assertEquals(2, hits.size)
        assertEquals("trickystore", hits.single { it.rule.id == "rule.trickystore" }.rule.framework)
        val mixed = ScoreModel().score(findings + path, hits).frameworkScores
        assertEquals(scores["ATTESTATION_SPOOF"], mixed["ATTESTATION_SPOOF"])
        assertEquals(5 + 18, mixed["trickystore"])
    }

    @Test
    fun softwareRootClaimStaysGenericAndDoesNotConcludeAlone() {
        val finding = f("attest.software_root_hardware_claim", null, Finding.Category.ATTESTATION_SPOOF, Confidence.C)
            .copy(collector = CollectorId.C13_ATTESTATION)
        val findings = listOf(finding, finding)
        val hits = engine.evaluate(findings)
        assertEquals("rule.attestation_integrity", hits.single().rule.id)
        val verdict = ScoreModel().score(findings, hits)
        assertEquals(mapOf("ATTESTATION_SPOOF" to 5 + 18), verdict.frameworkScores)
        assertEquals(false, verdict.conclusive)
    }

    @Test
    fun susfsVectorViaFstypeCross() {
        val hits = engine.evaluate(listOf(f("mount.fstype_cross.123", null, Finding.Category.ROOT_KERNEL, Confidence.A)))
        assertEquals("susfs", hits.first { it.rule.id == "rule.susfs" }.rule.framework)
    }

    @Test
    fun shamikoVectorViaTooClean() {
        val hits = engine.evaluate(listOf(f("mount.too_clean", null, Finding.Category.ANTI_DETECT_PRESENT, Confidence.B)))
        assertTrue(hits.any { it.rule.id == "rule.anti_detect" })
    }


}
