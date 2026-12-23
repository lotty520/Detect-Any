package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlinx.serialization.json.Json
import kotlin.test.*

class ScreenPrivacyTest {
    private val marker = "PrivateMarker"
    private val fields = mapOf("device" to marker, "pkgHash" to "987654321", "component" to marker, "chain" to marker)
    private val service = Finding("automation.known.org.$marker", C11_BEHAVIORAL, Confidence.B,
        AUTOMATION, marker, marker, fields + ("canPerformGestures" to "true"))
    private val remote = Finding("screenshare.remote_desktop.$marker", C12_SCREEN_SHARE, Confidence.B,
        REMOTE_CONTROL, marker, marker, fields + ("accessibility" to "ENABLED"))

    private fun scan(vararg rows: Finding): DetectionEngine.ScanReport {
        val engine = DetectionEngine(rows.groupBy { it.collector }.map { (owner, hits) -> object : Collector {
            override val id = owner
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, hits)
        } }, RulesEngine(BundledRuleSet.ruleSet))
        return try { engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null)) } finally { engine.shutdown() }
    }

    @Test fun oneProjectionForTwoCollectorsAndDuplicates() {
        val report = scan(service, remote, remote.copy(ruleId = remote.ruleId + "2"), remote)
        val baseline = scan(service)
        assertEquals(baseline.verdict.riskScore, report.verdict.riskScore)
        val ui = ReportPresenter.present(report)
        val json = ReportExporter.export(report)
        val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
        for (text in listOf(ui.toString(), json)) {
            assertFalse(marker in text)
            assertFalse("987654321" in text)
        }
        assertEquals("R401", ui.riskTypes.single().code)
        assertEquals(listOf(1, 2, 3), out.appListEvidence)
        assertEquals(3, out.evidenceVector.size)
        assertEquals(ui.findings.map { it.ruleId }, out.findings.map { it.ruleId })
        assertEquals(out.findings[1].ruleId, out.findings[3].ruleId)
        assertNotEquals(out.findings[1].ruleId, out.findings[2].ruleId)
        assertEquals(ui.frameworkScores, out.frameworkScores)
        assertEquals(baseline.verdict.frameworkScores.values.sorted(), out.frameworkScores.values.sorted())
        assertEquals("true", ui.findings.first().raw["canPerformGestures"])
    }

    @Test fun coverageDoesNotChangeTheVerdictOrSurviveTierSwitch() {
        val meta = mapOf("screen.recording" to "UNSUPPORTED", "screen.endpoint" to "UNAVAILABLE",
            "screen.pointer" to "INSUFFICIENT", "screen.route" to "TRUNCATED", "screen.location" to marker)
        var blocked = false
        val engine = DetectionEngine(listOf(object : Collector {
            override val id = C12_SCREEN_SHARE
            override fun collect(input: ScanInput) = CollectorResult(id,
                if (blocked) CollectorResult.Status.BLOCKED else CollectorResult.Status.OK, meta = meta)
        }), RulesEngine(BundledRuleSet.ruleSet))
        fun report(tier: ScanTier) = engine.scan(ScanInput(tier, 33, 35, null, null), tier)
        try {
            val raw = report(ScanTier.L2)
            val ui = ReportPresenter.present(raw)
            val screen = requireNotNull(ui.screenCoverage)
            assertTrue(screen.limited)
            assertEquals(listOf(1, 2, 2, 3), screen.sections.values.map { it.size })
            assertEquals(8, screen.group.evidence.size)
            assertTrue(screen.group.evidence.values.containsAll(listOf("Insufficient samples", "Unavailable", "Truncated", "Unsupported")))
            assertFalse(marker in ui.toString())
            assertEquals(0, ui.riskScore)
            assertTrue(ui.riskTypes.isEmpty())
            assertFalse("screen." in ReportExporter.export(raw))
            blocked = true
            assertEquals(setOf("Blocked"), ScreenCoverage.from(report(ScanTier.L2)).group.evidence.values.toSet())
            assertEquals(setOf("Not run"), ScreenCoverage.from(report(ScanTier.L1)).group.evidence.values.toSet())
        } finally { engine.shutdown() }
    }

    @Test fun sdkDisplayHistoryIsOnlyAvailableInCollectorMetadata() {
        val base = scan(remote)
        val counts = mapOf("screen.displayAdded" to "1", "screen.displayRemoved" to "2",
            "screen.displayChanged" to "3")
        for (state in listOf("WAITING", "UNAVAILABLE", "TRUNCATED", "ACTIVE")) {
            val observation = mapOf("screen.displayEvents" to state) +
                if (state == "ACTIVE") counts else emptyMap()
            val updated = base.copy(collectorResults = base.collectorResults.map {
                it.copy(meta = it.meta + observation)
            })
            assertEquals(ReportPresenter.present(base), ReportPresenter.present(updated))
            assertEquals(ReportExporter.export(base, nowMs = 1234), ReportExporter.export(updated, nowMs = 1234))
        }
    }

    @Test fun recordingExplanationStaysInCurrentCapabilitiesOnly() {
        val recording = Finding("screenshare.recording_active", C12_SCREEN_SHARE, Confidence.C,
            SCREEN_SHARE, null, "fixture", mapOf("stateVisible" to "true"))
        for (base in listOf(scan(recording, remote, service), scan(remote))) {
            for (value in listOf("VISIBLE", "NOT_VISIBLE", "UNKNOWN", "UNSUPPORTED", "UNAVAILABLE")) {
                val updated = base.copy(collectorResults = base.collectorResults.map {
                    if (it.collector != C12_SCREEN_SHARE) it else it.copy(meta = mapOf("screen.recording" to value))
                })
                val model = ReportPresenter.present(updated)
                val screen = requireNotNull(model.screenCoverage)
                when (value) {
                    "VISIBLE" -> assertTrue(screen.recordingNote.orEmpty().contains("UID"))
                    "NOT_VISIBLE" -> assertTrue(screen.recordingNote.orEmpty().contains("Other mirroring methods"))
                    else -> assertNull(screen.recordingNote)
                }
                val original = ReportPresenter.present(base)
                assertEquals(original.copy(screenCoverage = null), model.copy(screenCoverage = null))
                assertEquals(base.coverage, updated.coverage)
                assertEquals(ReportExporter.export(base, nowMs = 1234), ReportExporter.export(updated, nowMs = 1234))
            }
        }
    }

    @Test fun historicalProjectionDoesNotRescore() {
        val old = remote.copy(ruleId = "screenshare.virtual_display_shell_control", category = SCREEN_SHARE)
        val report = scan(old, remote)
        val out = ReportExporter.readRedacted(ReportExporter.export(report))
        assertEquals("R503", out.riskTypes!!.single().code)
        for (version in 1..3) {
            val raw = out.copy(schemaVersion = version, riskScore = 79,
                riskTypes = if (version < 3) null else out.riskTypes,
                appListEvidence = if (version < 3) null else out.appListEvidence,
                frameworkScores = mapOf(marker to 77),
                evidenceVector = listOf(old.ruleId, remote.ruleId),
                findings = listOf(old, remote).map {
                    ReportExporter.ExportedReport.ExportedFinding(it.ruleId, it.collector.name, "B",
                        it.category.name, marker, marker, fields)
                })
            val serializer = ReportExporter.ExportedReport.serializer()
            val clean = ReportExporter.readRedacted(Json.encodeToString(serializer, raw))
            val json = Json.encodeToString(serializer, clean)
            assertFalse(marker in json)
            assertFalse("987654321" in json)
            assertEquals(79, clean.riskScore)
            assertEquals(raw.riskTypes, clean.riskTypes)
            assertEquals("B", clean.findings.first().confidence)
            assertTrue(clean.findings.first().detail.contains("Historical"))
        }
    }
}
