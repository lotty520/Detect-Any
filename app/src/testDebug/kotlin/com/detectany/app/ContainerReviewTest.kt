package com.detectany.app

import com.detectany.app.ui.containerReview
import com.detectany.identity.*
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.*
import org.junit.Test

class ContainerReviewTest {
    private val snapshot = mapOf(
        "av.state" to "SUSPICIOUS", "av.required" to "LIMITED", "av.uid" to "DENIED",
        "av.group" to "UNKNOWN", "av.data" to "OTHER", "av.apk" to "INSTALL",
        "av.link" to "NONE", "av.legacyUid" to "false", "av.legacyPath" to "false",
    )

    @Test fun codeSourceResultIndependentOfIdentityAndProductionReport() {
        val table = ModuleRules(1, mapOf("engine.so" to ModuleFamily.ENGINE, "bridge.so" to ModuleFamily.BRIDGE))
        val snapshot = SourceFacts(1, listOf(LinkedModule("libdetectany_native.so", 1, false),
            LinkedModule("engine.so", 2, true), LinkedModule("bridge.so", 2, false)), setOf(1), 1)
        val summary = interpretSources(snapshot, table)!!.project()
        var data = emptyMap<String,String>()
        val memory = object : Collector {
            override val id = CollectorId.C6_MEMORY_MAP
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK,
                findings = listOf(Finding("mem.hidden_mapping", id, Confidence.B, Finding.Category.ZYGISK,
                    null, "synthetic")), meta = data)
        }
        val identity = object : Collector {
            override val id = CollectorId.C10_VIRTUAL_ENV
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK,
                meta = mapOf("ri.failure" to "TIMEOUT"))
        }
        val engine = DetectionEngine(listOf(memory, identity), RulesEngine(BundledRuleSet.ruleSet))
        fun scan() = engine.scan(ScanInput(ScanTier.L2, 33, 35, null, null), ScanTier.L2)
        try {
            val before = scan()
            assertNull(IdentityDebug.sourceObservations(before))
            data = summary
            val after = scan()
            assertEquals("SUSPECTED_DROIDPLUGIN_HOST", IdentityDebug.sourceObservations(after)?.get("Code source"))
            assertEquals(before.findings, after.findings)
            assertEquals(before.verdict, after.verdict)
            assertEquals(before.coverage.collectors, after.coverage.collectors)
            assertEquals(ReportPresenter.present(before).riskTypes, ReportPresenter.present(after).riskTypes)
            assertEquals(ReportExporter.export(before.copy(elapsedMs = 0), nowMs = 0),
                ReportExporter.export(after.copy(elapsedMs = 0), nowMs = 0))
            data = summary + ("cs.gaps" to "0,0,0,0,0")
            assertNull(IdentityDebug.sourceObservations(scan()))
        } finally {
            engine.shutdown()
        }
    }

    @Test fun sameScanOnlyAndNoProductionEffect() {
        var data = emptyMap<String, String>()
        val collector = object : Collector {
            override val id = CollectorId.C10_VIRTUAL_ENV
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, meta = data)
        }
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        fun scan(tier: ScanTier) = engine.scan(ScanInput(tier, 35, 35, null, null), tier)
        try {
            val before = scan(ScanTier.L2)
            assertNull(containerReview(before))
            assertNull(IdentityDebug.observations(before))
            for (tier in ScanTier.entries) {
                val level = if (tier == ScanTier.L3) 3 else 2
                val ri = interpret(ReplayFixture.facts(tier = level), Rules()).project(level)
                data = snapshot + ri
                val result = scan(tier)
                assertEquals(tier != ScanTier.L1, IdentityDebug.observations(result) != null)
                assertFalse(ReportExporter.export(result).contains(ReplayFixture.marker))
                assertFalse(ReportExporter.export(result).contains("ri.root"))
                data = snapshot + ri + ("ri.nodes" to "99")
                assertNull(IdentityDebug.observations(scan(tier)))
                data = snapshot
                assertNull(IdentityDebug.observations(scan(tier)))
            }
            data = snapshot
            for (tier in listOf(ScanTier.L2, ScanTier.L3)) {
                val current = scan(tier)
                assertEquals("SUSPICIOUS", containerReview(current)?.evidence?.get("Assessment"))
                assertEquals(before.verdict, current.verdict)
                assertEquals(before.coverage.collectors, current.coverage.collectors)
                assertTrue(ReportPresenter.present(current).riskTypes.isEmpty())
                val json = ReportExporter.export(current)
                assertFalse("av." in json || "SUSPICIOUS" in json)
            }
            assertNull(containerReview(scan(ScanTier.L1)))
            data = snapshot - "av.link"
            assertNull(containerReview(scan(ScanTier.L2)))
            data = snapshot + ("av.data" to "SENSITIVE_VALUE")
            assertNull(containerReview(scan(ScanTier.L2)))
        } finally {
            engine.shutdown()
        }
    }

    @Test fun debugMetadataCannotUpgradeDegradedOrBlockedCoverage() {
        var status = CollectorResult.Status.DEGRADED
        val collector = object : Collector {
            override val id = CollectorId.C10_VIRTUAL_ENV
            override fun collect(input: ScanInput) = CollectorResult(id, status, meta = snapshot)
        }
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        try {
            val input = ScanInput(ScanTier.L2, 35, 35, null, null)
            val limited = engine.scan(input)
            assertEquals(ScanCoverage.State.LIMITED, limited.coverage.state)
            assertNull(containerReview(limited))
            status = CollectorResult.Status.BLOCKED
            val incomplete = engine.scan(input)
            assertEquals(ScanCoverage.State.INCOMPLETE, incomplete.coverage.state)
            assertNull(containerReview(incomplete))
        } finally {
            engine.shutdown()
        }
    }

    @Test fun timeoutDoesNotPublishLateData() {
        val delayed = object : Collector {
            override val id = CollectorId.C10_VIRTUAL_ENV
            override fun collect(input: ScanInput): CollectorResult {
                Thread.sleep(500)
                return CollectorResult(id, CollectorResult.Status.OK, meta = snapshot)
            }
        }
        val engine = DetectionEngine(listOf(delayed), RulesEngine(BundledRuleSet.ruleSet), collectorTimeoutMs = 20)
        try {
            val report = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
            assertEquals(ScanCoverage.Reason.TIMEOUT, report.coverage.collectors.single().reason)
            assertNull(containerReview(report))
        } finally {
            engine.shutdown()
        }
    }
}
