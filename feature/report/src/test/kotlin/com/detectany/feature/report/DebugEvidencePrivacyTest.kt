package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** DR-NFR-001: check each report boundary including historical data. */
class DebugEvidencePrivacyTest {
    private val tracer = "48192071"
    private val parent = "48192072"
    private val path = "private-fixture-component"
    private val markers = listOf(tracer, parent, path)
    private val environment = DebugEnvironment(true, true, true, PowerSource.USB, true, true)
    private val rows = listOf(
        Finding("selfguard.tracer_pid", C7_CODE_INTEGRITY, Confidence.B, Finding.Category.HOOK,
            null, "TracerPid=$tracer", mapOf("tracerPid" to tracer)),
        Finding("behavior.ptrace_residue", C8_BEHAVIOR, Confidence.A, Finding.Category.ZYGISK,
            null, "parent=$parent", mapOf("ppid" to parent, "msg" to parent)),
        Finding("frida.external_mapping", C9_INSTRUMENTATION, Confidence.B, Finding.Category.INSTRUMENTATION,
            null, "directory/$path", mapOf("path" to path.hashCode().toString())),
    )

    private fun record(label: String, fields: List<Pair<String, Map<String, String>>>) {
        assertEquals(markers.size, fields.size)
        fields.forEach { (detail, raw) ->
            assertTrue(raw.isEmpty(), label)
            assertTrue(markers.none { it in detail }, label)
            assertFalse(path.hashCode().toString() in detail, label)
        }
    }

    @Test fun projectionExportAndReadbackAreMeasuredSeparately() {
        val sources = listOf(C8_BEHAVIOR, C9_INSTRUMENTATION, C12_SCREEN_SHARE).map { owner ->
            object : Collector {
                override val id = owner
                override fun collect(input: ScanInput) = CollectorResult(
                    id, CollectorResult.Status.OK, rows.filter { it.collector == id },
                    if (id == C12_SCREEN_SHARE) environment.toMeta() else emptyMap(),
                )
            }
        }
        val engine = DetectionEngine(sources, RulesEngine(BundledRuleSet.ruleSet))
        val report = try {
            engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null), extraFindings = rows.take(1))
        } finally {
            engine.shutdown()
        }
        val model = ReportPresenter.present(report)
        assertEquals(8, model.debugGroup?.evidence?.size)
        record("model", rows.map { row ->
            model.findings.single { it.ruleId == row.ruleId }.let { it.detail to it.raw }
        })
        val json = ReportExporter.export(report, nowMs = 1)
        val forbidden = environment.toMeta().keys + listOf("adbConnected", "adbAuthorized", "debugEnvironment")
        assertTrue(forbidden.none { it in json })
        assertTrue(markers.none { it in json })
        assertFalse(path.hashCode().toString() in json)
        val wire = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
        val reread = ReportExporter.readRedacted(json)
        for ((label, result) in listOf("v3-export" to wire, "v3-read" to reread)) {
            assertEquals(3, result.schemaVersion)
            record(label, rows.map { row ->
                result.findings.single { it.ruleId == row.ruleId }.let { it.detail to it.raw }
            })
        }
    }

    @Test fun directHistoricalInputsDoNotPassThroughTheCurrentExporter() {
        for (version in listOf(null, 1, 2, 3)) {
            val prefix = version?.let { "\"schemaVersion\":$it," }.orEmpty()
            val json = """{ $prefix
              "exportedAtMs":1,"appVersion":"fixture","tier":"L2","riskScore":71,
              "conclusive":true,"elapsedMs":1,"categories":[],"frameworkScores":{},
              "evidenceVector":[],"degradedCollectors":[],"findings":[
                {"ruleId":"selfguard.tracer_pid","collector":"C7_CODE_INTEGRITY",
                 "confidence":"B","category":"HOOK","framework":null,
                 "detail":"trace $tracer","raw":{"tracerPid":"$tracer"}},
                {"ruleId":"behavior.ptrace_residue","collector":"C8_BEHAVIOR",
                 "confidence":"A","category":"ZYGISK","framework":null,
                 "detail":"parent $parent","raw":{"ppid":"$parent","msg":"$parent"}},
                {"ruleId":"frida.external_mapping","collector":"C9_INSTRUMENTATION",
                 "confidence":"B","category":"INSTRUMENTATION","framework":null,
                 "detail":"directory/$path","raw":{"path":"transformed"}}
              ]}"""
            val history = ReportExporter.readRedacted(json)
            assertEquals(version ?: 1, history.schemaVersion)
            assertEquals(71, history.riskScore)
            assertTrue(history.conclusive)
            record("history-${version ?: "default"}", history.findings.map { it.detail to it.raw })
        }
    }
}
