package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.CollectorResult.Status
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ScanComparison.Companion.compare
import com.detectany.feature.report.ScanComparison.Unavailable
import kotlin.test.Test
import kotlin.test.assertEquals

class ScanComparisonTest {
    private fun report(
        statuses: Map<CollectorId, Status> = emptyMap(),
        gate: String = "BLOCKED",
        hits: Map<CollectorId, String> = emptyMap(),
        paths: PathCoverage? = null,
    ): ReportModel {
        val probes = CollectorId.entries.take(12).map { key ->
            object : Collector {
                override val id = key
                override fun collect(input: ScanInput) = CollectorResult(
                    id, statuses[id] ?: Status.OK,
                    listOfNotNull(hits[id]?.let { Finding("test.$id", id, Confidence.B, Finding.Category.HOOK, it, "test", emptyMap()) }),
                    if (id == C1_PATH && paths != null) paths.toMeta() else mapOf("unixGate" to gate),
                )
            }
        }
        val engine = DetectionEngine(probes, RulesEngine(BundledRuleSet.ruleSet))
        return try {
            ReportPresenter.present(engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null)))
        } finally {
            engine.shutdown()
        }
    }

    @Test fun blockedAndRecoveredRoundsAreNotTrends() {
        val old = report(hits = mapOf(C9_INSTRUMENTATION to "frida")).copy(riskScore = 94)
        val blocked = report(listOf(C6_MEMORY_MAP, C7_CODE_INTEGRITY, C9_INSTRUMENTATION)
            .associateWith { Status.BLOCKED }).copy(riskScore = 78)
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(old, blocked))
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(blocked, blocked))
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(blocked, old))
        assertEquals<ScanComparison>(Unavailable.DIFFERENT_SCOPE, compare(old, old.copy(tier = "L1")))
        val unknown = old.copy(findings = old.findings.map { it.copy(collector = "unknown") })
        assertEquals<ScanComparison>(Unavailable.UNKNOWN_SOURCE, compare(unknown, old))
        assertEquals<ScanComparison>(ScanComparison.Delta(0, emptyList(), emptyList()), compare(old, old))
    }

    @Test fun platformExceptionIsNarrow() {
        val limited = mapOf(C4_ENDPOINT to Status.DEGRADED)
        val a = report(limited)
        assertEquals<ScanComparison>(ScanComparison.Delta(0, emptyList(), emptyList()), compare(a, a))
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(a, report()))
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(a, report(limited, "ALLOWED")))
        val hit = report(limited, hits = mapOf(C4_ENDPOINT to "test"))
        assertEquals<ScanComparison>(Unavailable.UNKNOWN_SOURCE, compare(hit, a))
        assertEquals<ScanComparison>(Unavailable.UNKNOWN_SOURCE, compare(a, hit))
    }

    @Test fun pathLimitPreservesOnlyComparableDeltas() {
        val both = mapOf(C1_PATH to Status.DEGRADED, C4_ENDPOINT to Status.DEGRADED)
        val paths = PathCoverage(0, 17, 16, 0)
        val a = report(both, paths = paths)
        assertEquals<ScanComparison>(ScanComparison.Delta(0, emptyList(), emptyList()), compare(a, a))
        val changed = report(both, paths = PathCoverage(0, 18, 15, 0))
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(a, changed))
        assertEquals<ScanComparison>(Unavailable.PARTIAL_SCAN, compare(a, report(both, paths = paths.copy(failed = 1))))
        val hit = report(both, paths = paths.copy(present = 1), hits = mapOf(C1_PATH to "test"))
        assertEquals<ScanComparison>(Unavailable.UNKNOWN_SOURCE, compare(hit, hit))
    }

    @Test fun compareOnlyRiskTypesAcrossSources() {
        val a = report(hits = mapOf(C1_PATH to "kept", C2_MOUNT to "kept", C5_APP_FINGERPRINT to "old"))
        val b = report(hits = mapOf(C2_MOUNT to "kept", C3_PROPERTY to "new"))
        assertEquals<ScanComparison>(ScanComparison.Delta(b.riskScore - a.riskScore, emptyList(), emptyList()), compare(a, b))
        val empty = report()
        assertEquals<ScanComparison>(ScanComparison.Delta(a.riskScore, listOf("R201"), emptyList()), compare(empty, a))
        assertEquals<ScanComparison>(ScanComparison.Delta(-a.riskScore, emptyList(), listOf("R201")), compare(a, empty))
    }
}
