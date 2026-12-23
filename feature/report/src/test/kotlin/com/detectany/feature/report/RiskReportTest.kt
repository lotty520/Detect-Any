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
    @Test fun profileObservationIsDirectButCannotInfluenceScoreOrRuleBonuses() {
        val observed = UserEnvironment(UserEnvironment.Type.WORK, UserEnvironment.Basis.USER_FLAGS,
            false, true, true, 2, 1, false)
        val clone = Finding("virtual.clone_user", C10_VIRTUAL_ENV, Confidence.C, VIRTUAL_ENV, "clone_user", "Clone")
        var rows = emptyList<Finding>()
        var state = observed
        val collector = object : Collector {
            override val id = C10_VIRTUAL_ENV
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, rows, state.toMeta())
        }
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        fun scan(tier: ScanTier = ScanTier.L2) = engine.scan(ScanInput(tier, 35, 35, null, null), tier)
        try {
            val report = scan()
            val ui = ReportPresenter.present(report)
            assertEquals(0, ui.riskScore)
            assertTrue(!ui.conclusive && ui.frameworkScores.isEmpty() && ui.categories.isEmpty())
            assertEquals("Work profile", ui.userGroup?.evidence?.get("Current user type"))
            assertEquals("1", ui.userGroup?.evidence?.get("Other profiles with this app"))
            assertEquals("R307", ui.userGroup?.code)
            assertTrue(ui.riskTypes.isEmpty() && ui.findings.isEmpty())
            assertTrue(ui.appListEvidence.isEmpty())
            val json = ReportExporter.export(report)
            assertTrue("user.type" !in json && "user.managed" !in json && "user.visible" !in json)
            val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
            assertEquals(ui.riskTypes, out.riskTypes)
            assertTrue(out.findings.isEmpty() && out.evidenceVector.isEmpty() && "R307" !in json)
            assertEquals(null, ReportPresenter.present(scan(ScanTier.L1)).userGroup)
            state = observed.copy(type = UserEnvironment.Type.CLONE, basis = UserEnvironment.Basis.USER_TYPE,
                managed = false, otherInstalls = 0)
            rows = listOf(clone)
            val single = scan()
            state = state.copy(otherInstalls = 1)
            val both = scan()
            assertEquals(10, single.verdict.riskScore)
            assertEquals(single.verdict.frameworkScores, both.verdict.frameworkScores)
            assertEquals(single.verdict.riskScore, both.verdict.riskScore)
            assertEquals(listOf("R303"), ReportPresenter.present(both).riskTypes.map { it.code })
            assertEquals("R307", ReportPresenter.present(both).userGroup?.code)
            rows = emptyList()
            state = observed.copy(otherInstalls = 0)
            val clean = ReportPresenter.present(scan())
            assertTrue(clean.riskTypes.isEmpty())
            assertEquals("USER_ENVIRONMENT", clean.userGroup?.code)
            assertEquals("0", clean.userGroup?.evidence?.get("Other profiles with this app"))
            state = observed.copy(otherInstalls = null)
            val unknown = ReportPresenter.present(scan())
            assertEquals("USER_ENVIRONMENT", unknown.userGroup?.code)
            assertEquals("Unknown", unknown.userGroup?.evidence?.get("Other profiles with this app"))
            assertEquals("Unknown", unknown.userGroup?.evidence?.get("Installs by user type"))
            state = observed.copy(type = UserEnvironment.Type.SYSTEM, basis = UserEnvironment.Basis.USER_TYPE,
                system = true, managed = false, profile = false, visibleUsers = 4, otherInstalls = 2, workInstalls = 1,
                otherTypes = mapOf(UserEnvironment.Type.CLONE to 1, UserEnvironment.Type.WORK to 1))
            val primary = scan()
            val visible = ReportPresenter.present(primary)
            val card = requireNotNull(visible.userGroup)
            assertEquals("R307", card.code)
            assertEquals("3", card.evidence["Visible app installs including self"])
            assertEquals("System user × 1\nWork profile × 1\nClone profile × 1", card.evidence["Installs by user type"])
            assertTrue(visible.riskTypes.isEmpty() && visible.findings.isEmpty() && visible.riskScore == 0)
            val exported = ReportExporter.export(primary)
            assertTrue("user.installs" !in exported && "CLONE" !in exported && "R307" !in exported)
        } finally {
            engine.shutdown()
        }
    }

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
        assertEquals("Local app list match", ReportPresenter.present(report).findings.single().detail)
    }
}
