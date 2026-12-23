package com.detectany.app

import com.detectany.app.ui.evidenceTitle
import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.*
import org.junit.Test

class HostingReportTest {
    @Test fun independentDirectEvidenceWithoutVirtualRuleBonus() {
        val base = "/data/app/MarkerHomeQ73/base.apk"
        val foreign = "/data/app/MarkerGuestQ73/lib/arm64"
        val modules = listOf(
            "$base!/lib/arm64-v8a/libdetectany_native.so\t4096",
            "$foreign/libDroidPluginEngineProtected.so\t4200",
            "$foreign/libdocker-jni-1.5.so\t4300",
        )
        val memory = MemoryMapCollector(
            mapsReader = { listOf("1000-2000 r-xp 00000000 00:00 0 $base") },
            fdNames = { emptyList() }, solist = { modules + modules },
            rwxProbe = { 1 }, installation = { base to null },
        )
        val rules = RulesEngine(BundledRuleSet.ruleSet)
        val engine = DetectionEngine(listOf(memory), rules)
        val report = try {
            engine.scan(ScanInput(ScanTier.L2, 33, 35, null, null), ScanTier.L2)
        } finally {
            engine.shutdown()
        }
        assertTrue(rules.evaluate(report.findings).isEmpty())
        assertEquals(mapOf("VIRTUAL_ENV" to 5), report.verdict.frameworkScores)
        assertFalse(report.verdict.conclusive)
        val ui = ReportPresenter.present(report)
        assertEquals("R302", ui.riskTypes.single().code)
        assertEquals(listOf(0), ui.riskTypes.single().evidenceIndices)
        assertTrue(ui.appListEvidence.isEmpty())
        val row = ui.findings.single()
        assertEquals("WEAK", row.confidenceLabel)
        assertEquals("Suspected DroidPlugin hosting", row.evidenceTitle())
        assertEquals("hosting.droidplugin", row.ruleId)
        val json = ReportExporter.export(report)
        val exported = ReportExporter.readRedacted(json)
        assertEquals(3, exported.schemaVersion)
        assertEquals("DIRECT", exported.findings.single().source)
        assertEquals(ui.riskTypes, exported.riskTypes)
        for (token in listOf("MarkerHomeQ73", "MarkerGuestQ73", ".so", "/data/app/", "cs.signal")) {
            assertFalse(token in json || token in ui.toString())
        }
    }
}
