package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.hostingEvidence
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ContainerRegressionTest {
    private fun observation(id: String, level: Confidence) = Finding(
        id, CollectorId.C10_VIRTUAL_ENV, level, Finding.Category.VIRTUAL_ENV, null, "synthetic",
    )

    private val uid = observation("virtual.uid_mismatch", Confidence.C)
    private val path = observation("virtual.container.path", Confidence.B)
    private val clone = observation("virtual.clone_user", Confidence.C).copy(framework = "clone_user")
    private val sensor = observation("emulator.sensor_constant", Confidence.B).copy(category = Finding.Category.EMULATOR)

    private fun scan(vararg rows: Finding, meta: Map<String, String> = emptyMap()): DetectionEngine.ScanReport {
        val collector = object : Collector {
            override val id = CollectorId.C10_VIRTUAL_ENV
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, rows.toList(), meta)
        }
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        return try {
            engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
        } finally {
            engine.shutdown()
        }
    }

    @Test fun historicalContainerEvidenceIsFilteredBeforePresentationAndExport() {
        val marker = "PRIVATE_CONTAINER_MARKER"
        val old = "/data/user/0/$marker"
        val digest = old.hashCode().toString()
        val dirty = scan(
            path.copy(detail = old, raw = mapOf("expected" to digest, "actual" to digest)),
            uid.copy(detail = marker, raw = mapOf("pkgMissing" to "true", "cgroupMismatch" to marker, "path" to old)),
            sensor, meta = mapOf("container.debug" to marker),
        )
        val clean = scan(path, uid, sensor)
        assertEquals(clean.verdict, dirty.verdict)
        val ui = ReportPresenter.present(dirty)
        val json = ReportExporter.export(dirty)
        for (token in listOf(marker, digest)) {
            assertTrue(token !in ui.toString() && token !in json)
        }
        assertTrue(ui.findings.first().raw.isEmpty())
        assertEquals(mapOf("pkgMissing" to "true"), ui.findings[1].raw)
        assertEquals(50, ui.riskScore)
        assertEquals(listOf(path.ruleId, uid.ruleId, sensor.ruleId), ui.findings.map { it.ruleId })
        assertEquals(old, dirty.findings.first().detail)
    }

    // AVR-NFR-002: feed historical JSON directly. A fresh export would hide the defect.
    @Test fun directReadFiltersOldContainerFieldsWithoutRebuildingHistory() {
        val serializer = ReportExporter.ExportedReport.serializer()
        for (version in listOf(null, 1, 2, 3)) {
            val schema = version?.let { "\"schemaVersion\": $it," }.orEmpty()
            val json = """
                {
                  $schema
                  "exportedAtMs": 1, "appVersion": "fixture", "tier": "L2",
                  "riskScore": 71, "conclusive": true, "elapsedMs": 2,
                  "categories": ["VIRTUAL_ENV"], "frameworkScores": {"VIRTUAL_ENV": 37},
                  "evidenceVector": ["virtual.container.path", "virtual.uid_mismatch"],
                  "degradedCollectors": [],
                  "findings": [
                    {"ruleId":"virtual.container.path","collector":"C10_VIRTUAL_ENV",
                     "confidence":"C","category":"VIRTUAL_ENV","framework":null,
                     "detail":"/data/user/0/PRIVATE_PATH","raw":{"actual":"75239167","expected":"PRIVATE_DIGEST"}},
                    {"ruleId":"virtual.uid_mismatch","collector":"C10_VIRTUAL_ENV",
                     "confidence":"B","category":"VIRTUAL_ENV","framework":null,
                     "detail":"PRIVATE_UID","raw":{"pkgMissing":"true","cgroupMismatch":"TRUE","path":"PRIVATE_FIELD"}},
                    {"ruleId":"virtual.uid_mismatch","collector":"C10_VIRTUAL_ENV",
                     "confidence":"C","category":"VIRTUAL_ENV","framework":null,
                     "detail":"PRIVATE_PROCESS","raw":{"pkgMissing":"1","cgroupMismatch":"false","unknown":"true"}}
                  ]
                }
            """.trimIndent()
            val original = Json.decodeFromString(serializer, json)
            val clean = ReportExporter.readRedacted(json)
            val encoded = Json.encodeToString(serializer, clean)
            for (token in listOf("PRIVATE_", "75239167", "/data/user/", "hosting.droidplugin")) {
                assertTrue(token !in clean.toString() && token !in encoded, "schema=$version token=$token")
            }
            assertEquals(version ?: 1, clean.schemaVersion)
            assertEquals(original, clean.copy(findings = original.findings))
            val (directory, first, second) = original.findings
            val directoryText = "Private data directory does not contain the application package name."
            val ownershipText = "Process ownership differs from the package or control group."
            assertEquals(listOf(
                directory.copy(detail = directoryText, raw = emptyMap()),
                first.copy(detail = ownershipText, raw = mapOf("pkgMissing" to "true")),
                second.copy(detail = ownershipText, raw = mapOf("cgroupMismatch" to "false")),
            ), clean.findings)
            assertEquals(clean, ReportExporter.readRedacted(encoded))
        }
    }

    @Test fun mixedContainerEvidenceKeepsItsScoreAndIndicesThroughRedaction() {
        val marker = "PRIVATE_HOST"
        val listed = uid.copy(ruleId = "app.$marker", collector = CollectorId.C5_APP_FINGERPRINT)
        val clean = scan(uid, path, hostingEvidence, listed).copy(elapsedMs = 0)
        val dirty = scan(
            uid.copy(detail = marker, raw = mapOf("pkgMissing" to marker)),
            path.copy(raw = mapOf("expected" to marker)),
            hostingEvidence.copy(detail = marker, raw = mapOf("library" to marker)),
            listed, meta = mapOf("ri.loader" to marker, "cs.signal" to marker),
        ).copy(elapsedMs = 0)
        assertEquals(clean.verdict, dirty.verdict)
        assertEquals(mapOf("VIRTUAL_ENV" to 39), dirty.verdict.frameworkScores)
        assertEquals(12, dirty.verdict.riskScore)
        assertTrue(!dirty.verdict.conclusive)
        val ui = ReportPresenter.present(dirty)
        val baseline = ReportPresenter.present(clean)
        assertEquals(baseline.coverage.collectors, ui.coverage.collectors)
        assertEquals(baseline.summary, ui.summary)
        assertEquals(baseline.findings, ui.findings)
        assertEquals("R302", ui.riskTypes.single().code)
        assertEquals(listOf(0, 1, 2), ui.riskTypes.single().evidenceIndices)
        assertEquals(listOf(3), ui.appListEvidence)
        assertEquals(hostingEvidence.detail, ui.findings[2].detail)
        val json = ReportExporter.export(dirty, nowMs = 0)
        assertEquals(ReportExporter.export(clean, nowMs = 0), json)
        assertTrue(marker !in json && marker !in ui.toString())
        val serializer = ReportExporter.ExportedReport.serializer()
        val exported = Json.decodeFromString(serializer, json)
        assertEquals(ui.riskTypes, exported.riskTypes)
        assertEquals(ui.appListEvidence, exported.appListEvidence)
        val history = exported.copy(findings = exported.findings.mapIndexed { index, row ->
            if (index == 2) row.copy(detail = marker, raw = mapOf("address" to marker), framework = marker)
            else row
        })
        val reread = ReportExporter.readRedacted(Json.encodeToString(serializer, history))
        assertEquals(exported, reread)
        assertTrue(marker !in Json.encodeToString(serializer, reread))
    }

    @Test fun attributionDoesNotBecomeAnExtraVoteOrLeakIntoJson() {
        val profile = UserEnvironment(
            UserEnvironment.Type.CLONE, UserEnvironment.Basis.USER_TYPE, false, true, false, 3, 2, false,
        )
        val listed = uid.copy(ruleId = "app.synthetic", collector = CollectorId.C5_APP_FINGERPRINT)
        val base = scan(uid, path, clone)
        val linked = scan(uid, path, clone, listed, meta = profile.toMeta() + ("av.link" to "LINKED"))
        val ui = ReportPresenter.present(linked)
        assertEquals(ReportPresenter.present(base).summary, ui.summary)
        assertEquals(base.verdict.frameworkScores, linked.verdict.frameworkScores)
        assertEquals("R307", ui.userGroup?.code)
        assertEquals(listOf(0, 1), ui.riskTypes.single { it.code == "R302" }.evidenceIndices)
        assertEquals(listOf(2), ui.riskTypes.single { it.code == "R303" }.evidenceIndices)
        assertEquals(listOf(3), ui.appListEvidence)
        val text = ReportExporter.export(linked)
        val exported = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), text)
        assertEquals(3, exported.schemaVersion)
        assertEquals(ui.riskTypes, exported.riskTypes)
        assertEquals(ui.appListEvidence, exported.appListEvidence)
        assertTrue("R307" !in text && "av.link" !in text && "LINKED" !in text)
    }

    @Test fun rejectedReplacementLosesSingleSignalsAndCrossDomainVerdict() {
        // AV-FR-006. This candidate exists only in the counterfactual replay.
        val simulated = observation("virtual.container.runtime", Confidence.C)
        fun check(score: Int, conclusive: Boolean, vararg input: Finding) {
            val actual = scan(*input).verdict
            assertEquals(score, actual.riskScore)
            assertEquals(conclusive, actual.conclusive)
        }
        check(0, false)
        check(8, false, uid)
        check(10, false, path)
        check(10, false, uid, path)
        check(8, false, simulated)
        check(50, true, uid, path, sensor)
        check(18, false, simulated, sensor)
        val rules = RulesEngine(BundledRuleSet.ruleSet)
        val before = scan(uid, path, sensor)
        val after = scan(simulated, sensor)
        val bonus = listOf("rule.emulator" to 14, "rule.virtual_env" to 14)
        for (run in listOf(before, after)) {
            assertEquals(bonus, rules.evaluate(run.findings).map { it.rule.id to it.rule.weight }.sortedBy { it.first })
        }
        assertEquals(mapOf("VIRTUAL_ENV" to 34, "EMULATOR" to 29), before.verdict.frameworkScores)
        assertEquals(mapOf("VIRTUAL_ENV" to 19, "EMULATOR" to 29), after.verdict.frameworkScores)
        assertEquals(RiskRating.MEDIUM, ReportPresenter.present(before).summary.rating)
        assertEquals(RiskRating.LOW, ReportPresenter.present(after).summary.rating)
        check(10, false, clone)
        check(12, false, clone, simulated)
        val mixed = scan(uid, path, clone)
        assertEquals(mapOf("VIRTUAL_ENV" to 34, "clone_user" to 5), mixed.verdict.frameworkScores)
        assertEquals(setOf("R302", "R303"), ReportPresenter.present(mixed).riskTypes.map { it.code }.toSet())
        assertTrue(mixed.verdict.evidenceVector.containsAll(listOf(uid.ruleId, path.ruleId, clone.ruleId)))
    }

    @Test fun runtimeDiagnosticsCannotChangeAttributionOrScore() {
        val input = arrayOf(uid, path, clone,
            observation("selfguard.repackaged_signature", Confidence.A).copy(
                collector = CollectorId.C7_CODE_INTEGRITY, category = Finding.Category.REPACKAGED),
            observation("mem.libart_cow", Confidence.B).copy(
                collector = CollectorId.C6_MEMORY_MAP, category = Finding.Category.ZYGISK),
            observation("frida.rwx.anon_clusters", Confidence.B).copy(
                collector = CollectorId.C9_INSTRUMENTATION, category = Finding.Category.INSTRUMENTATION),
            *Array(5) { observation("mem.hidden_mapping", Confidence.B).copy(
                collector = CollectorId.C6_MEMORY_MAP, category = Finding.Category.ZYGISK) })
        val profile = UserEnvironment(UserEnvironment.Type.CLONE, UserEnvironment.Basis.USER_TYPE,
            false, true, false, 3, 2, false).toMeta()
        val before = scan(*input, meta = profile)
        val after = scan(*input, meta = profile + mapOf("ri.summary" to "DIFFERENCE", "ri.loader" to "PRIVATE_MARKER"))
        assertEquals(before.verdict, after.verdict)
        assertEquals(before.coverage.collectors, after.coverage.collectors)
        assertEquals(before.findings, after.findings)
        val model = ReportPresenter.present(after)
        assertEquals("R307", model.userGroup?.code)
        assertEquals(setOf("R302", "R303", "R205", "R202", "R203", "R206"), model.riskTypes.map { it.code }.toSet())
        assertEquals(5, model.riskTypes.single { it.code == "R206" }.evidenceIndices.size)
        assertEquals(ReportPresenter.present(before).riskTypes, model.riskTypes)
        assertEquals(ReportExporter.export(before.copy(elapsedMs = 0), nowMs = 0), ReportExporter.export(after.copy(elapsedMs = 0), nowMs = 0))
        assertTrue("PRIVATE_MARKER" !in model.toString())
    }
}
