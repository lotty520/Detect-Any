package com.detectany.app

import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.collectors.props.PropertyAnalyzer
import com.detectany.core.engine.ScoreModel
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallBackend
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import org.junit.Assert.assertEquals
import org.junit.Test

/** ENG-FR-004. Exercise the legacy chain with synthetic readings, without invoking JNI. */
class LegacyL1ReplayTest {
    private val entries = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db)
    private val rules = RulesEngine(BundledRuleSet.ruleSet)
    private val quick = entries.paths.filter { it.confidence != Confidence.C }

    private fun paths(errors: List<Int>): CollectorResult {
        val byPath = quick.map { it.path }.zip(errors).toMap()
        require(byPath.size == quick.size && errors.size == quick.size)
        val reads = mutableListOf<String>()
        val backend = object : SyscallBackend {
            override fun statSvc(path: String): StatOutcome {
                reads.add(path)
                return StatOutcome.Errno(byPath.getValue(path))
            }
            override fun statLibc(path: String) = StatOutcome.Errno(2)
        }
        val executor = TriplePathExecutor(backend) { StatOutcome.Errno(2) }
        val result = PathProbeCollector(entries.paths, executor).collect(ScanInput(ScanTier.L1, 35, 35, null, null))
        assertEquals(quick.map { it.path }, reads)
        return result
    }

    private fun verify(findings: List<Finding>, score: Int, conclusive: Boolean, vararg ids: String) {
        assertEquals(ids.toList(), findings.map { it.ruleId })
        val verdict = ScoreModel().score(findings, rules.evaluate(findings))
        assertEquals(score, verdict.riskScore)
        assertEquals(conclusive, verdict.conclusive)
    }

    @Test fun absentCountsDoNotEncodeNativeErrnoDisagreement() {
        val absent = paths(List(quick.size) { 2 })
        val different = paths(List(quick.size) { if (it == 0) 20 else 2 })
        for (result in listOf(absent, different)) {
            assertEquals(PathCoverage(0, quick.size, 0, 0), PathCoverage.from(result))
        }
        verify(absent.findings, 0, false)
        verify(different.findings, 50, true, "triple.svc_libc.${quick.first().id}")
    }

    @Test fun equalPairsStillNeedTheIndependentTagPredicate() {
        fun equalTags(value: String) = PropertyAnalyzer.analyze(
            mapOf("ro.build.tags" to value, "ro.bootimage.build.tags" to value), entries.properties,
        )
        verify(equalTags("release-keys"), 0, false)
        verify(equalTags("test-keys"), 4, false, "prop.test_keys")
    }

    @Test fun onlyNullFallsBackToTheFirstBootValue() {
        val boot = "ro.boot.verifiedbootstate"
        val residue = entries.properties.single { it.id == "prop.zygisk_denylists" }
        val initial = mapOf(boot to "green", residue.keyPrefix to "fixture")
        for (second in listOf("green", "orange", "", null)) {
            var rechecks = 0
            val findings = PropertyAnalyzer.analyze(initial, entries.properties) { key ->
                if (key == boot) {
                    rechecks++
                    second
                } else null
            }
            assertEquals(1, rechecks)
            if (second == null || second == "green") {
                verify(findings, 50, true, residue.id, "prop.verified_boot_lie")
            } else {
                verify(findings, 10, false, residue.id)
            }
        }
    }

    @Test fun blockedPathsRetainFailureCountsWithoutEvidence() {
        for (failed in listOf(0, 1, quick.size)) {
            val result = paths(List(quick.size) { if (it < failed) 5 else 13 })
            assertEquals(CollectorResult.Status.BLOCKED, result.status)
            assertEquals(PathCoverage(0, 0, quick.size, failed), PathCoverage.from(result))
            assertEquals(emptyList<Finding>(), result.findings)
        }
    }
}
