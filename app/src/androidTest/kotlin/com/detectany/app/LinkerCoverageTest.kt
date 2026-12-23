package com.detectany.app

import android.os.Build
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.LinkerCoverageJni
import com.detectany.core.rules.RuleSet
import com.detectany.core.rules.RulesEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Test-only C6. Never register this instance with the production scan. */
private class CoverageCollector(private val sample: () -> String?) : Collector {
    override val id = CollectorId.C6_MEMORY_MAP

    override fun collect(input: ScanInput): CollectorResult {
        val value = try {
            sample()
        } catch (_: LinkageError) {
            null
        } catch (_: RuntimeException) {
            null
        }
        if (value == null) return CollectorResult(id, CollectorResult.Status.BLOCKED)
        return CollectorResult(id, CollectorResult.Status.OK, meta = mapOf("coverage" to value))
    }
}

/** Run with -e linkerReview 1. All samples include instrumentation overhead. */
class LinkerCoverageTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val input = ScanInput(
        ScanTier.L2, Build.VERSION.SDK_INT, inst.targetContext.applicationInfo.targetSdkVersion, null, null,
    )

    @Test
    fun unavailableIsBlocked() {
        for (collector in listOf(CoverageCollector { null }, CoverageCollector { throw UnsatisfiedLinkError() })) {
            assertEquals(CollectorResult(collector.id, CollectorResult.Status.BLOCKED), collector.collect(input))
        }
    }

    @Test
    fun compareBeforeAndAfterScan() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("linkerReview") == "1")
        val engine = DetectionEngine(listOf(CoverageCollector { LinkerCoverageJni.sample() }), RulesEngine(RuleSet(0)))
        val tally = "[0-9]+/[0-9]+"
        val delta = "$tally[+]$tally-$tally"
        val format = Regex(
            "page=[1-9][0-9]*( segments=[1-9][0-9]* rows=[1-9][0-9]* apkPages=$tally){2}" +
                " forward=$delta( load=$tally)? reverse=$delta( (jit|art|vdso|apk|so|memfd|anon|file)=$tally)*",
        )

        fun capture(phase: String) {
            val report = engine.scan(input)
            val result = report.collectorResults.single()
            assertEquals(CollectorResult.Status.OK, result.status)
            assertTrue(result.findings.isEmpty())
            assertEquals(0, report.verdict.riskScore)
            val counts = result.meta.getValue("coverage")
            assertTrue("Unexpected coverage output", format.matches(counts))
            inst.sendStatus(2, Bundle().apply {
                putString("linkerReview", "$phase ms=${report.elapsedMs} $counts")
            })
        }

        try {
            capture("before")
            val scan = ScanOrchestrator(inst.targetContext).scan(ScanTier.L2)
            assertEquals(
                CollectorResult.Status.OK,
                scan.collectorResults.single { it.collector == CollectorId.C6_MEMORY_MAP }.status,
            )
            capture("after")
        } finally {
            engine.shutdown()
        }
    }
}
