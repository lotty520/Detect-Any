package com.detectany.app

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import org.junit.Assert.assertEquals
import org.junit.Test

class ScanPlanTest {
    @Test fun productPlanIsIndependentOfRegistrations() {
        val ids = CollectorId.entries
        val full = ids.take(12)
        assertEquals(setOf(ids[0], ids[2]), ScanOrchestrator.expectedCollectors(ScanTier.L1))
        assertEquals(full.toSet(), ScanOrchestrator.expectedCollectors(ScanTier.L2))
        assertEquals(ids.toSet(), ScanOrchestrator.expectedCollectors(ScanTier.L3))
        val engine = DetectionEngine(
            full.map { key -> object : Collector {
                override val id = key
                override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK)
            } },
            RulesEngine(BundledRuleSet.ruleSet),
            expectedCollectors = ScanOrchestrator.Companion::expectedCollectors,
        )
        try {
            for (tier in ScanTier.entries) {
                val coverage = engine.scan(ScanInput(tier, 35, 35, null, null), tier).coverage
                assertEquals(ScanOrchestrator.expectedCollectors(tier), coverage.collectors.map { it.id }.toSet())
                if (tier == ScanTier.L2) {
                    val c8 = CollectorResult(CollectorId.C8_BEHAVIOR, CollectorResult.Status.OK,
                        meta = mapOf("apd.outcome" to "private-marker", "apatchRet" to "private-marker"))
                    val report = DetectionEngine.ScanReport(tier,
                        com.detectany.core.engine.ScoreModel().score(emptyList(), emptyList()),
                        listOf(c8), emptyList(), 0, coverage)
                    val exported = com.detectany.feature.report.ReportExporter.export(report)
                    org.junit.Assert.assertFalse(exported.contains("private-marker"))
                    org.junit.Assert.assertFalse(exported.contains("apd.outcome"))
                }
                if (tier == ScanTier.L3) {
                    assertEquals(13, coverage.collectors.size)
                    assertEquals(ScanCoverage.Status.MISSING, coverage.collectors.last().status)
                    assertEquals(ScanCoverage.State.INCOMPLETE, coverage.state)
                } else assertEquals(ScanCoverage.State.COMPLETE, coverage.state)
            }
        } finally {
            engine.shutdown()
        }
    }

    @Test fun localWeakFingerprintsNeverExceedTheirConfiguredGrade() {
        val lists = com.detectany.data.signature.LocalAppLists.parse(
            """{"schemaVersion":1,"apps":[{"id":"app.sample","packageNames":["org.example.app"],
                "framework":"sample","category":"VIRTUAL_ENV","confidence":"C","dexStrings":["sample"]}]}""",
        )
        val entries = lists.collectorEntries(com.detectany.data.signature.BundledSignatureDb.db).apps
        val entry = entries.single()
        val pkg = entry.packageNames.first()
        val matcher = com.detectany.collectors.appfp.AppFingerprintMatcher
        assertEquals(Confidence.C, matcher.match(entry.copy(dexStrings = emptyList()), pkg, null, emptySet())?.confidence)
        assertEquals(Confidence.C, matcher.match(entry, pkg, null, setOf(entry.dexStrings.first()))?.confidence)
        assertEquals(Confidence.C, matcher.match(entry, pkg, null, emptySet())?.confidence)
    }
}
