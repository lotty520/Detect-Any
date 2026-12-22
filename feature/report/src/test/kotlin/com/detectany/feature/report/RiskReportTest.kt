package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage.State
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json

class RiskReportTest {
    @Test fun ratingRespectsCoverageAndExistingColorBands() {
        for (score in 0..100) for (state in State.entries) {
            val expected = when (score) {
                in 70..100 -> RiskRating.HIGH
                in 40..69 -> RiskRating.MEDIUM
                else -> if (state == State.COMPLETE) RiskRating.LOW else RiskRating.INSUFFICIENT
            }
            assertEquals(expected, RiskRating.of(score, state))
        }
    }

    @Test fun multipleFrameworksAndDuplicatesKeepDistinctIndices() {
        val a = Finding("mount.overlay.1", C2_MOUNT, Confidence.C, ROOT_KERNEL, "one", "")
        val b = Finding("prop.verified_boot_lie", C3_PROPERTY, Confidence.A, ANTI_DETECT_PRESENT, null, "")
        val hits = EvidenceIndex.build(listOf(a, b, a.copy(framework = "two"), a)).riskTypes
        assertEquals(listOf("R103", "R104"), hits.map { it.code })
        assertEquals(listOf(1), hits.first().evidenceIndices)
        assertEquals(listOf(0, 2, 3), hits.last().evidenceIndices)
    }

    @Test fun signalsUseSpecificTypesWithoutPromotingAccessibilityToControl() {
        val shared = Finding("prop.zygisk_denylists", C3_PROPERTY, Confidence.B, ROOT_USERSPACE, "zygisknext", "")
        assertEquals(RiskType.R202, RiskType.of(shared))
        val cases = mapOf(
            "automation.unknown.demo" to "R401", "input.accessibility_ratio" to "R403",
            "overlay.touch_obscured" to "R505", "screenshare.recording_active" to "R502",
            "screenshare.virtual_display_observed" to "R504", "screenshare.virtual_display_shell_control" to "R503",
            "network.vpn_active" to "R601", "network.proxy_set" to "R602", "system_ca.demo" to "R603",
        )
        for ((id, expected) in cases) {
            val f = Finding(id, C12_SCREEN_SHARE, Confidence.C,
                if (id.startsWith("overlay.")) OVERLAY_INJECTION else AUTOMATION, null, "")
            assertEquals(expected, RiskType.of(f).name, id)
        }
        assertTrue(RiskType.entries.none { it.name in setOf("R802", "R804") })
    }

    @Test fun appOnlyReportIsSeparateAndDoesNotExportPrivateMarkers() {
        val probe = object : Collector {
            override val id = C5_APP_FINGERPRINT
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, listOf(
                Finding("app.demo", id, Confidence.B, ROOT_KERNEL, "demo", "org.example.private",
                    mapOf("package" to "org.example.private", "probes" to "privateMarker")),
            ))
        }
        val engine = DetectionEngine(listOf(probe), RulesEngine(BundledRuleSet.ruleSet))
        val report = try { engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null)) } finally { engine.shutdown() }
        val json = ReportExporter.export(report)
        assertTrue("org.example.private" !in json && "privateMarker" !in json)
        val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
        assertEquals(RiskSummary(0, RiskRating.LOW, false, "COMPLETE"), out.summary)
        assertEquals(emptyList(), out.riskTypes)
        assertEquals(listOf(0), out.appListEvidence)
        assertEquals("APP_LIST", out.findings.single().source)
        assertEquals("org.example.private", ReportPresenter.present(report).findings.single().detail)
    }
}
