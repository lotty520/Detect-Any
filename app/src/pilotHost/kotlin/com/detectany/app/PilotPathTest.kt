package com.detectany.app

import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.data.signature.*
import com.detectany.protocol.v1.Reading
import com.detectany.engine.*
import com.detectany.protocol.v1.*
import org.junit.Test
import org.junit.Assert.*
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportExporter

class PilotPathTest : LegacyL1PathTest() {
    override fun runCollector(backend: SyscallBackend, java: TriplePathExecutor.JavaStatView): CollectorResult {
        val entries = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db)
        val collector = PathCapture(entries.paths, backend, java)
        val result = collector.collect(ScanInput(ScanTier.L1, 35, 35, null, null))
        val rows = collector.rows
        assertEquals(4, rows.size)
        val counts = PathCoverage(
            rows.count { it.direct == Reading.PRESENT }, rows.count { it.direct == Reading.ABSENT },
            rows.count { it.direct == Reading.DENIED || it.direct == Reading.READ_FAILED },
            rows.count { it.direct == Reading.READ_FAILED },
        )
        assertEquals(PathCoverage.from(result), counts)
        val round = PilotRound(PilotPlan.PATH)
        val facts = round.admit(round.paths(rows))
        val item = facts.items.single()
        assertEquals(counts.failed, item.counts.failed)
        assertEquals(counts.resolved, item.counts.resolved)
        assertEquals(counts.inaccessible, item.counts.inaccessible)
        assertEquals(counts.resolved > 0, facts.hasEvidenceInput)
        assertEquals(when (counts.status) {
            CollectorResult.Status.OK -> AcceptedFacts.Coverage.COMPLETE
            CollectorResult.Status.DEGRADED -> AcceptedFacts.Coverage.LIMITED
            else -> AcceptedFacts.Coverage.INCOMPLETE
        }, facts.coverage)
        val decision = evaluate(facts)
        val refs = pathRefs(facts, result.findings)
        assertEquals(emptySet<String>(), differences(facts, result.findings, decision, refs))
        val summary = SummaryFormatter().format(decision, SummaryFormatter.Access.BUSINESS_V1)
        assertEquals(facts.coverage, summary.coverage)
        assertEquals(decision.score, summary.risk?.score)
        assertEquals(decision.conclusive, summary.risk?.conclusive)
        assertEquals(decision.rating, summary.risk?.rating)
        if (summary.risk != null) checkExport(result, decision)
        if (decision.bonuses.isNotEmpty()) {
            val altered = DecisionResult(decision.score, decision.conclusive, facts.coverage,
                decision.riskCodes, facts.scanId(), decision.evidence, decision.domains,
                decision.bonuses + (decision.bonuses.keys.first() to 0))
            assertEquals(setOf("bonus"), differences(facts, result.findings, altered, refs))
            assertEquals(setOf("reference"), differences(facts, result.findings, decision, refs.drop(1)))
        }
        return result
    }

    @Test fun timeoutIsNotZero() {
        val round = PilotRound(PilotPlan.PATH)
        val timeout = round.header(PilotPlan.PATH).setStatus(ExecutionStatus.TIMEOUT).setReason(Reason.DEADLINE)
            .setCoverage(ItemCoverage.newBuilder().setPlanned(4).setProgress(Progress.UNKNOWN)).build()
        val facts = round.admit(timeout)
        assertEquals(AcceptedFacts.Status.TIMEOUT, facts.items.single().status)
        assertFalse(facts.hasEvidenceInput)
        assertNull(evaluate(facts).score)
        assertNull(facts.items.single().counts.attempted)
    }

    // Only synthetic inputs may enter the legacy export comparator.
    private fun checkExport(result: CollectorResult, decision: DecisionResult) {
        val fixed = object : Collector {
            override val id = CollectorId.C1_PATH
            override fun collect(input: ScanInput) = result
        }
        val engine = DetectionEngine(listOf(fixed), RulesEngine(BundledRuleSet.ruleSet))
        try {
            val old = engine.scan(ScanInput(ScanTier.L1,35,35,null,null),ScanTier.L1)
            val wire = ReportExporter.export(old, appVersion = "fixture", nowMs = 1L)
            val data = ReportExporter.readRedacted(wire)
            assertEquals(3,data.schemaVersion)
            assertEquals(decision.score,data.riskScore)
            assertEquals(decision.conclusive,data.conclusive)
            assertEquals(decision.domains,data.frameworkScores)
            assertEquals(decision.evidence.map { it.id }.distinct(),data.evidenceVector)
            assertEquals(decision.riskCodes,data.riskTypes?.map { it.code.drop(1).toInt() })
            assertEquals(decision.coverage.name,data.coverage?.state)
            assertEquals(decision.rating?.name ?: "INSUFFICIENT",data.summary?.rating?.name)
        } finally { engine.shutdown() }
    }
}
