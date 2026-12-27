package com.detectany.selfguard

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Verify the decision path on the host and the native observations on device.
 */
class SelfGuardTest {
    @Test fun observationUsesEachConfiguredSourceOnce() {
        val reads = IntArray(3)
        val inspection = SelfGuardService(
            { reads[0]++; sigB }, { reads[1]++; null }, { reads[2]++; -1L },
            sigA, 42L, ByteArray::contentEquals,
        ).inspectWithStatus()
        assertEquals(listOf(1, 1, 1), reads.toList())
        assertEquals(SelfGuardService.Baseline.DIFFERENT, inspection.signature)
        assertEquals(SelfGuardService.Baseline.UNAVAILABLE, inspection.dex)
        assertTrue(!inspection.traceReadable && !inspection.traced)
        assertEquals("selfguard.repackaged_signature", inspection.findings.single().ruleId)
        val absent = SelfGuardService({ error("signature") }, { error("dex") }, { 0 }, null, null)
            .inspectWithStatus()
        assertEquals(SelfGuardService.Baseline.NOT_CONFIGURED, absent.signature)
        assertEquals(SelfGuardService.Baseline.NOT_CONFIGURED, absent.dex)
    }


    @Test fun dexFilterMatchesBuildForEverySuffixAndRejectsNestedFiles() {
        val pattern = Regex("classes[0-9]*[.]dex")
        val inputs = listOf("", "classes.dex", "classes02.dex", "classes123456789012345.dex",
            "classes. dex", "assets/classes.dex", "classes.dex\n", "classes.dex.dex", "Classes.dex",
            "classes", ".dex", "classes１.dex", "classes٣.dex", "classes2.DEX")
        for (name in inputs + (0..127).map { "classes1${it.toChar()}2.dex" }) {
            assertEquals(pattern.matches(name), SelfGuardService.isDexEntry(name), name)
        }
    }

    private val sigA = ByteArray(32) { it.toByte() }
    private val sigB = ByteArray(32) { (it + 1).toByte() }

    private fun service(
        sig: ByteArray? = null,
        crc: Long? = null,
        tracer: Long = 0,
        readTrace: () -> Long = { tracer },
        expSig: ByteArray = sigA,
        expCrc: Long = 42L,
    ) = SelfGuardService(
        signatureSha256 = { sig },
        dexCrc = { crc },
        tracerPid = readTrace,
        expectedSignature = expSig,
        expectedDexCrc = expCrc,
        bytesEqual = { a, b -> a.contentEquals(b) },
    )

    @Test
    fun multidexIncludesSecondaryFilesAndDuplicates() {
        val crc = SelfGuardService.aggregateDexCrc(listOf(1L, 2L))
        assertEquals(crc, SelfGuardService.aggregateDexCrc(listOf(2L, 1L)))
        assertTrue(crc != SelfGuardService.aggregateDexCrc(listOf(1L, 3L)))
        assertTrue(crc != SelfGuardService.aggregateDexCrc(listOf(1L, 2L, 2L)))
        kotlin.test.assertFailsWith<IllegalArgumentException> { SelfGuardService.aggregateDexCrc(emptyList()) }
    }

    @Test
    fun noBaselineNeverSelfCalibrates() {
        val guard = SelfGuardService(
            signatureSha256 = { error("no reference") }, dexCrc = { error("no reference") },
            tracerPid = { 0 },
            expectedSignature = null, expectedDexCrc = null,
        )
        assertTrue(!guard.integrityConfigured)
        assertTrue(guard.inspect().isEmpty())
    }

    @Test
    fun signatureMismatchYieldsRepackagedFinding() {
        val f = service(sig = sigB, expSig = sigA).inspect()
        assertEquals("selfguard.repackaged_signature", f.single().ruleId)
        assertEquals(Confidence.A, f.single().confidence)
        assertEquals(Finding.Category.REPACKAGED, f.single().category)
    }

    @Test
    fun dexCrcMismatchYieldsFinding() {
        val f = service(crc = 1234L, expCrc = 5678L).inspect()
        assertEquals("selfguard.dex_crc", f.single().ruleId)
        assertEquals(Confidence.B, f.single().confidence)
    }

    @Test
    fun tracerPidDetected() {
        val f = service(tracer = 90210).inspect()
        val hit = f.first { it.ruleId == "selfguard.tracer_pid" }
        assertTrue("90210" !in hit.detail && hit.raw.isEmpty())
        assertEquals(Confidence.B, hit.confidence)
        assertEquals(Finding.Category.HOOK, hit.category)
        assertEquals(CollectorId.C7_CODE_INTEGRITY, hit.collector)
    }

    @Test
    fun noBackgroundWorkOrCachedProbeAtConstruction() {
        var reads = 0
        val guard = service(readTrace = { reads++; 0L })
        assertEquals(0, reads)
        repeat(2) { guard.inspect() }
        assertEquals(2, reads)
        assertTrue(guard.javaClass.declaredFields.none {
            java.util.concurrent.Executor::class.java.isAssignableFrom(it.type)
        })
    }

    @Test
    fun independentObservationsRetainOnlyTheirOwnFindings() {
        val sequence = listOf(7L, -1L, 0L, 12L, 0L).iterator()
        val guard = service(readTrace = { sequence.next() })
        for (expected in listOf(1, 0, 0, 1, 0)) {
            assertEquals(expected, guard.inspect().size)
        }
    }

    @Test
    fun anUnreadableSampleIsNotAnObservedZero() {
        for (trace in listOf(-1L, 0L, 1L)) {
            val result = service(tracer = trace).inspectWithStatus()
            assertEquals(trace >= 0, result.traceReadable)
            assertEquals(trace > 0, result.findings.isNotEmpty())
        }
    }

    @Test
    fun failedSampleCannotInheritTraceOrSuppressIntegrity() {
        var calls = 0
        val guard = service(sig = sigB, readTrace = {
            if (++calls == 1) 99L else throw SecurityException("unavailable")
        })
        assertEquals(2, guard.inspect().size)
        val second = guard.inspectWithStatus()
        assertTrue(!second.traceReadable)
        assertEquals(listOf("selfguard.repackaged_signature"), second.findings.map { it.ruleId })
    }

    @Test
    fun cleanEnvironmentQuiet() {
        assertEquals(0, service(sig = sigA, crc = 42L, expSig = sigA, expCrc = 42L).inspect().size)
    }

    @Test
    fun nullInputsAreSkipped() {
        assertEquals(0, service(sig = null, crc = null).inspect().size)
    }

    @Test
    fun tracerPidParsesStatusText() {
        val status = """
            Name:    com.detectany.app
            State:   S
            TracerPid:	4711
            Threads:	17
        """.trimIndent()
        val pid = status.lineSequence()
            .firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')?.trim()?.toLongOrNull() ?: -1
        assertEquals(4711L, pid)
    }

    // Response behavior.

    private fun finding() = Finding("x", CollectorId.C7_CODE_INTEGRITY, Confidence.A, Finding.Category.REPACKAGED, null, "t", emptyMap())

    // DBG-FR-004: measure policy time, not the duration of a real scan.
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun silentResponseDelaysAndNeverThrows() = runTest {
        val input = listOf(finding())
        val calls = mutableListOf<Pair<Long, List<Finding>>>()
        val policy = SilentResponsePolicy { calls += testScheduler.currentTime to it }
        policy.handle(emptyList())
        assertTrue(calls.isEmpty())
        assertEquals(0L, testScheduler.currentTime)
        policy.handle(input)
        assertEquals(listOf(5_000L to input), calls)
        assertEquals(5_000L, testScheduler.currentTime)
    }

    @Test
    fun silentResponseSwallowsCallbackExceptions() = runTest {
        var attempts = 0
        val policy = SilentResponsePolicy(delayMs = 10) {
            if (++attempts == 1) error("fixture failure")
        }
        policy.handle(listOf(finding()))
        assertEquals(1, attempts)
        policy.handle(listOf(finding()))
        assertEquals(2, attempts)
    }
}
