package com.detectany.app

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.rules.*
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.*
import org.junit.Test

class PilotProofTest {
    @Test fun legacyTimeoutFindingStillHasWeight() {
        val finding = Finding("attest.degraded.timeout", CollectorId.C13_ATTESTATION, Confidence.C,
            Finding.Category.ATTESTATION_SPOOF, null, "fixture")
        val engine = DetectionEngine(emptyList(), RulesEngine(BundledRuleSet.ruleSet))
        try {
            val report = engine.scan(ScanInput(ScanTier.L3, 35, 35, null, null), ScanTier.L3, listOf(finding))
            assertEquals(6, report.verdict.riskScore)
            assertEquals("R106", ReportPresenter.present(report).riskTypes.single().code)
        } finally {
            engine.shutdown()
        }
    }
}
