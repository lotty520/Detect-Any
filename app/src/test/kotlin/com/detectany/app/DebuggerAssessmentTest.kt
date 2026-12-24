package com.detectany.app

import com.detectany.collectors.instrumentprobe.C9Analyzer
import com.detectany.collectors.instrumentprobe.InstrumentProbeCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.DebugEnvironment
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category
import com.detectany.core.model.PowerSource
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import com.detectany.feature.report.ScanComparison
import com.detectany.selfguard.SelfGuardService
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Synthetic observations only. Use the app plan and the real scoring and report code. */
class DebuggerAssessmentTest {
    private val runner = Finding("automation.instrumented", C11_BEHAVIORAL, Confidence.B,
        Category.AUTOMATION, "instrumentation", "fixture")
    private val residue = Finding("behavior.ptrace_residue", C8_BEHAVIOR, Confidence.A,
        Category.ZYGISK, null, "fixture")
    private val retired = Finding("selfguard.debugger_attached", C7_CODE_INTEGRITY, Confidence.B,
        Category.HOOK, null, "historical fixture")
    private val cleanMap = "1000-2000 r--p 0 00:00 0"
    private val sharedMap = "6000-7000 r-xp 0 00:00 0 /sdcard/frida-agent.so"
    private val namedMap = "6000-7000 r-xp 0 00:00 0 /fixture/frida-agent.so"
    private val genericMap = "6000-7000 r-xp 0 00:00 0 /sdcard/fixture.so"

    // All input providers are synthetic. Never consult the host socket table.
    private fun instrument(
        maps: () -> List<String> = { listOf(cleanMap) },
        threads: () -> List<String> = { listOf("main") },
        candidates: () -> List<Int> = { emptyList() },
    ) = InstrumentProbeCollector(maps, threads, candidates)

    private fun self(trace: Long = 0, repackaged: Boolean = false) =
        SelfGuardService(
            signatureSha256 = { byteArrayOf(1) }, dexCrc = { null },
            tracerPid = { trace },
            expectedSignature = if (repackaged) byteArrayOf(2) else null,
            expectedDexCrc = null, bytesEqual = { a, b -> a.contentEquals(b) },
        ).inspect()

    private fun scan(
        tier: ScanTier = ScanTier.L2,
        signals: List<Finding> = emptyList(),
        extra: List<Finding> = emptyList(),
        managed: Boolean? = null,
        missing: CollectorId? = null,
        probe: Collector? = null,
        timeoutMs: Long = DetectionEngine.DEFAULT_COLLECTOR_TIMEOUT_MS,
    ): DetectionEngine.ScanReport {
        fun fixed(key: CollectorId) = object : Collector {
            override val id = key
            override fun collect(input: ScanInput): CollectorResult {
                val meta = if (key == C12_SCREEN_SHARE && managed != null) {
                    DebugEnvironment(true, true, true, PowerSource.USB, true, managed).toMeta()
                } else emptyMap()
                return CollectorResult(id, CollectorResult.Status.OK, signals.filter { it.collector == id }, meta)
            }
        }
        val engine = DetectionEngine(
            ScanOrchestrator.expectedCollectors(ScanTier.L2).filterNot { it == missing }.map { id ->
                probe?.takeIf { it.id == id } ?: fixed(id)
            },
            RulesEngine(BundledRuleSet.ruleSet),
            attestationCollector = fixed(C13_ATTESTATION),
            collectorTimeoutMs = timeoutMs,
            expectedCollectors = ScanOrchestrator.Companion::expectedCollectors,
        )
        return try {
            engine.scan(ScanInput(tier, 35, 35, null, null), tier, extra)
        } finally {
            engine.shutdown()
        }
    }

    private fun checkReport(
        report: DetectionEngine.ScanReport,
        score: Int,
        conclusive: Boolean,
        vararg codes: String,
    ) {
        val model = ReportPresenter.present(report)
        val exported = ReportExporter.readRedacted(ReportExporter.export(report, nowMs = 1))
        assertEquals(score, report.verdict.riskScore)
        assertEquals(conclusive, report.verdict.conclusive)
        assertEquals(score, model.riskScore)
        assertEquals(score, exported.riskScore)
        assertEquals(conclusive, exported.conclusive)
        assertEquals(report.findings.map { it.ruleId }.distinct(), report.verdict.evidenceVector)
        assertEquals(model.riskTypes, exported.riskTypes)
        assertEquals(codes.indices.groupBy { codes[it] }, model.riskTypes.associate { it.code to it.evidenceIndices })
        assertEquals(codes.size, exported.findings.size)
    }

    @Test fun managedAndNativeInputsHaveSeparateEvidenceAndScores() {
        // DBG-FR-003, design D2. Expected risk codes follow finding order.
        val managed = scan(managed = true)
        assertEquals(true, ReportPresenter.present(managed).debugEnvironment?.debuggerAttached)
        checkReport(managed, 0, false)
        val trace = self(trace = 1).single()
        checkReport(scan(extra = listOf(trace)), 6, false, "R204")
        checkReport(scan(extra = listOf(retired)), 0, false, "R204")
        val duplicate = trace.copy(detail = "second observation")
        checkReport(scan(extra = listOf(trace, duplicate)), 6, false, "R204", "R204")
        val both = self(trace = 1) + retired
        checkReport(scan(extra = both), 6, false, "R204", "R204")
        checkReport(scan(signals = listOf(runner)), 14, false, "R405")
        checkReport(scan(signals = listOf(runner), extra = both.take(1)), 50, true, "R405", "R204")
        val repeated = scan(extra = both + duplicate)
        assertEquals(mapOf("HOOK" to 15), repeated.verdict.frameworkScores)
        checkReport(repeated, 6, false, "R204", "R204", "R204")
    }

    @Test fun selfChecksCannotSupplyCoverageForTheCodeCollector() {
        for ((tier, count) in listOf(ScanTier.L1 to 2, ScanTier.L2 to 12, ScanTier.L3 to 13)) {
            val full = scan(tier, extra = self(trace = 1))
            checkReport(full, 6, false, "R204")
            assertEquals(count, full.coverage.collectors.size)
            assertEquals(ScanCoverage.State.COMPLETE, full.coverage.state)
            val absent = scan(tier, extra = self(trace = 1), missing = C7_CODE_INTEGRITY)
            val code = absent.coverage.collectors.singleOrNull { it.id == C7_CODE_INTEGRITY }
            if (tier == ScanTier.L1) {
                assertTrue(code == null)
            } else {
                assertEquals(ScanCoverage.Status.MISSING, code?.status)
                assertEquals(ScanCoverage.State.INCOMPLETE, absent.coverage.state)
            }
            checkReport(absent, 6, false, "R204")
        }
    }

    @Test fun parentEventAndIntegrityEvidenceDoNotSubstituteForTheCurrentTrace() {
        // DBG-FR-007: the time window is evaluated separately, not inferred from a score.
        val combined = scan(signals = listOf(residue), extra = self(trace = 1) + retired)
        checkReport(combined, 6, false, "R202", "R204", "R204")
        checkReport(scan(signals = listOf(residue), extra = self(-1)), 0, false, "R202")
        checkReport(scan(extra = self(repackaged = true)), 50, true, "R205")
        checkReport(scan(extra = self()), 0, false)
    }

    private fun DetectionEngine.ScanReport.c9() =
        collectorResults.single { it.collector == C9_INSTRUMENTATION }

    @Test fun compareVerifiedAbsenceWithMissingInputsAndBlockedRounds() {
        val previous = ReportPresenter.present(scan(probe = instrument({ listOf(sharedMap) })))
        fun change(next: DetectionEngine.ScanReport) =
            ScanComparison.compare(previous, ReportPresenter.present(next))
        val clean = scan(probe = instrument())
        assertEquals(ScanComparison.Delta(-previous.riskScore, emptyList(), listOf("R203")), change(clean))
        val failedSources = mutableListOf<String>()
        fun unavailable(source: String): Nothing {
            failedSources += source
            throw SecurityException("denied")
        }
        val denied = instrument({ unavailable("maps") }, { unavailable("threads") }, { unavailable("ports") })
        val failed = scan(probe = denied)
        assertEquals(setOf("maps", "threads", "ports"), failedSources.toSet())
        assertTrue(failed.c9().findings.isEmpty())
        assertEquals(CollectorResult.Status.BLOCKED, failed.c9().status)
        assertEquals(ScanCoverage.State.INCOMPLETE, failed.coverage.state)
        assertEquals(ScanComparison.Unavailable.PARTIAL_SCAN, change(failed))

        val blocked = object : Collector {
            override val id = C9_INSTRUMENTATION
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.BLOCKED)
        }
        assertEquals(ScanComparison.Unavailable.PARTIAL_SCAN, change(scan(probe = blocked)))
        val release = CountDownLatch(1)
        val timeout = try {
            scan(probe = instrument({
                release.await(5, TimeUnit.SECONDS)
                listOf(sharedMap)
            }), timeoutMs = 150)
        } finally {
            release.countDown()
        }
        val row = timeout.coverage.collectors.single { it.id == C9_INSTRUMENTATION }
        assertEquals(ScanCoverage.Reason.TIMEOUT, row.reason)
        assertEquals(ScanComparison.Unavailable.PARTIAL_SCAN, change(timeout))
        failedSources.clear()
        val quick = scan(ScanTier.L1, probe = denied)
        assertTrue(failedSources.isEmpty())
        assertTrue(quick.coverage.collectors.none { it.id == C9_INSTRUMENTATION })
        assertEquals(ScanComparison.Unavailable.DIFFERENT_SCOPE, change(quick))
    }

    @Test fun laterSuccessDoesNotVerifyPreviousReadsOrTheWholeCandidateSet() {
        var maps = 0
        var threads = 0
        val partial = scan(probe = instrument(
            maps = { if (++maps == 1) error("first read unavailable") else listOf(sharedMap) },
            threads = { if (++threads == 1) emptyList() else listOf("gmain", "gdbus") },
            candidates = { throw SecurityException("restricted") },
        )).c9()
        assertEquals(2, maps)
        assertEquals(2, threads)
        assertEquals(listOf("frida.external_mapping", "frida.glib_threads"), partial.findings.map { it.ruleId })
        assertEquals(listOf(C9Analyzer.FRIDA_DEFAULT_PORT), C9Analyzer.dbusCandidatePorts(emptyList()))
        val counted = partial.meta.filterKeys { it.endsWith("Hits") }.values.sumOf { it.toInt() }
        assertEquals(2, counted)
        assertEquals("1", partial.meta["externalHits"])
        assertEquals("1", partial.meta["glibHits"])
        assertEquals("UNAVAILABLE", partial.meta["mapsRead"])
        assertEquals("OK", partial.meta["externalRead"])
        assertEquals(CollectorResult.Status.DEGRADED, partial.status)
    }

    @Test fun unverifiedTraceOrChangedEndpointScopeCannotClearAnObservation() {
        val trace = ReportPresenter.present(scan(extra = self(1)).copy(traceReadable = true))
        val failed = ReportPresenter.present(scan().copy(traceReadable = false))
        assertEquals(ScanComparison.Unavailable.PARTIAL_SCAN, ScanComparison.compare(trace, failed))
        val endpoint = Finding("frida.dbus.port12345", C9_INSTRUMENTATION, Confidence.B,
            Category.INSTRUMENTATION, "frida", "fixture")
        val previous = ReportPresenter.present(scan(signals = listOf(endpoint))).copy(endpointScope = "OK")
        val limited = ReportPresenter.present(scan()).copy(endpointScope = "DEFAULT_ONLY")
        assertEquals(ScanComparison.Unavailable.DIFFERENT_SCOPE, ScanComparison.compare(previous, limited))
    }

    // DR-FR-003: preserve source indices independently of scoring.
    @Test fun mappingScoresRetainTheOriginalEvidenceIndices() {
        val named = scan(probe = instrument({ listOf(namedMap) }))
        val generic = scan(probe = instrument({ listOf(genericMap) }))
        checkReport(named, 14, false, "R203")
        checkReport(generic, 10, false, "R203")
        var snapshots = 0
        val shared = scan(probe = instrument(maps = {
            snapshots++
            listOf(sharedMap)
        }))
        assertEquals(1, snapshots)
        assertEquals(named.verdict.evidenceVector + generic.verdict.evidenceVector, shared.verdict.evidenceVector)
        checkReport(shared, 14, false, "R203", "R203")
        assertEquals(mapOf("frida" to 15, "INSTRUMENTATION" to 16), shared.verdict.frameworkScores)
        val sameDomain = scan(probe = instrument({ listOf(namedMap) }, { listOf("gum-js-loop") }))
        checkReport(sameDomain, 18, false, "R203", "R203")
        val duplicate = scan(signals = named.findings + named.findings)
        checkReport(duplicate, 14, false, "R203", "R203")
        val other = scan(probe = instrument({ listOf(namedMap.replace("frida-agent", "libdobby")) }))
        checkReport(other, 6, false, "R505")
        assertEquals(mapOf("modmenu" to 15), other.verdict.frameworkScores)
        val event = scan(signals = listOf(residue))
        checkReport(event, 0, false, "R202")
        assertTrue(event.verdict.frameworkScores.isEmpty())
        val alias = sharedMap.replace("frida-agent", "libfrida-gadget")
        checkReport(scan(probe = instrument({ listOf(alias) })), 14, false, "R203", "R203", "R203")
        for (order in listOf(listOf(sharedMap, genericMap), listOf(genericMap, sharedMap))) {
            checkReport(scan(probe = instrument({ order })), 50, true, "R203", "R203")
        }
        val mixed = scan(probe = instrument({ listOf(namedMap, namedMap.replace("frida-agent", "KittyMemory")) }))
        checkReport(mixed, 50, true, "R203", "R505")
        assertEquals(16, mixed.verdict.frameworkScores["INSTRUMENTATION"])

        val reversed = scan(signals = shared.findings.reversed())
        checkReport(reversed, 14, false, "R203", "R203")
        assertEquals(shared.verdict.frameworkScores, reversed.verdict.frameworkScores)
        assertEquals(shared.verdict.evidenceVector.reversed(), reversed.verdict.evidenceVector)
        assertEquals(reversed.findings.map { it.ruleId }, ReportPresenter.present(reversed).findings.map { it.ruleId })
    }

    @Test fun bundledFileEvidenceAndRuntimeSignalsUseOneRuleBonus() {
        val paths = BundledSignatureDb.db.paths.filter { it.id.startsWith("path.frida.") }
        assertTrue(paths.isNotEmpty())
        for (entry in paths) {
            val path = Finding(entry.id, C1_PATH, Confidence.valueOf(entry.confidence),
                Category.valueOf(entry.category), entry.framework, "fixture")
            val fileOnly = scan(ScanTier.L1, signals = listOf(path))
            checkReport(fileOnly, 14, false, "R203")
            val named = scan(signals = listOf(path), probe = instrument({ listOf(namedMap) }))
            checkReport(named, 18, false, "R203", "R203")
            assertEquals(mapOf("frida" to 30, "INSTRUMENTATION" to 16), named.verdict.frameworkScores)
            val generic = scan(signals = listOf(path), probe = instrument({ listOf(genericMap) }))
            checkReport(generic, 50, true, "R203", "R203")
            assertEquals(mapOf("frida" to 15, "INSTRUMENTATION" to 31), generic.verdict.frameworkScores)
        }
    }

    @Test fun neighbouringSignalsUseTheirOwnRiskCodesAndAppListIndices() {
        val tool = scan(probe = instrument({ listOf(namedMap) })).findings.single()
        val overlay = scan(probe = instrument({ listOf(namedMap.replace("frida-agent", "libdobby")) }))
            .findings.single()
        val installed = Finding("app.lsposed_manager", C5_APP_FINGERPRINT, Confidence.B,
            Category.HOOK, "lsposed", "fixture")
        val sources = linkedMapOf(
            Finding("prop.debuggable", C3_PROPERTY, Confidence.C, Category.ROOT_USERSPACE, null, "fixture") to "R107",
            Finding("sock.lsposed", C4_ENDPOINT, Confidence.C, Category.HOOK, "lsposed", "fixture") to "R201",
            Finding("mem.hidden_mapping", C6_MEMORY_MAP, Confidence.B, Category.ZYGISK, null, "fixture") to "R206",
            Finding("integrity.prologue.fixture", C7_CODE_INTEGRITY, Confidence.A, Category.HOOK, null, "fixture") to "R201",
            residue to "R202",
            tool to "R203",
            overlay to "R505",
            runner to "R405",
        )
        for ((source, code) in sources) {
            val model = ReportPresenter.present(scan(signals = listOf(source)))
            assertEquals(code, model.riskTypes.single().code)
            assertEquals(listOf(0), model.riskTypes.single().evidenceIndices)
        }
        val onlyApp = scan(signals = listOf(installed))
        assertEquals(0, onlyApp.verdict.riskScore)
        assertTrue(onlyApp.verdict.frameworkScores.isEmpty())
        assertTrue(ReportPresenter.present(onlyApp).riskTypes.isEmpty())

        val extra = self(trace = 1, repackaged = true)
        val expected = sources.mapKeys { it.key.ruleId } + mapOf(
            "selfguard.tracer_pid" to "R204", "selfguard.repackaged_signature" to "R205",
        )
        val withoutApp = scan(signals = sources.keys.toList(), extra = extra)
        val mixed = scan(signals = sources.keys.reversed() + installed, extra = extra, managed = true)
        assertEquals(withoutApp.verdict.riskScore, mixed.verdict.riskScore)
        assertEquals(withoutApp.verdict.frameworkScores, mixed.verdict.frameworkScores)
        val model = ReportPresenter.present(mixed)
        assertEquals(true, model.debugEnvironment?.debuggerAttached)
        assertEquals(listOf(mixed.findings.indexOf(installed)), model.appListEvidence)
        val indices = mixed.findings.indices.filterNot { it in model.appListEvidence }
        assertEquals(indices.groupBy { expected.getValue(mixed.findings[it].ruleId) },
            model.riskTypes.associate { it.code to it.evidenceIndices })
        val exported = ReportExporter.readRedacted(ReportExporter.export(mixed, nowMs = 1))
        assertEquals(model.riskTypes, exported.riskTypes)
        assertEquals(model.appListEvidence, exported.appListEvidence)
    }
}
