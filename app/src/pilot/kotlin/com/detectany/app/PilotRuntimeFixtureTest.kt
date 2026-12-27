package com.detectany.app

import com.detectany.collectors.codeintegrity.CodeIntegrityCollector
import com.detectany.collectors.instrumentprobe.InstrumentProbeCollector
import com.detectany.core.model.*
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.engine.RuntimeFacts
import com.detectany.sdk.internal.CodeReader
import com.detectany.sdk.internal.InstrumentReader
import com.detectany.sdk.InstrumentTargets
import com.detectany.fixtures.publicInstrumentTable
import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.sdk.BehaviorTargets
import org.junit.Assert.*
import org.junit.Test

class PilotRuntimeFixtureTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)

    @Test fun referenceUnavailableAndFailedDoNotEncodeDiagnosticText() {
        val missing = RuntimeTrial()
        val result = missing.observe(CodeIntegrityCollector(ownLib = { null })).collect(input)
        assertArrayEquals(missing.encodeCode(), CodeReader.unlocated())
        assertEquals(RuntimeFacts.CodeState.UNLOCATED, missing.compareCode(missing.encodeCode(), result).state)
        fun failed(text: String): ByteArray {
            val trial = RuntimeTrial()
            val legacy = trial.observe(CodeIntegrityCollector(ownLib = { throw SecurityException(text) })).collect(input)
            val bytes = trial.encodeCode()
            assertEquals(RuntimeFacts.CodeState.FAILED, trial.compareCode(bytes, legacy).state)
            return bytes
        }
        assertArrayEquals(failed("first"), failed("second"))
    }

    @Test fun pinnedBehaviorOrderCannotBeChanged() {
        val t = behaviorTable()
        val paths = t.paths.toMutableList()
        fun copy() = BehaviorTargets(t.first, t.second, t.command, t.expected, t.option,
            t.key, t.descriptor, t.control, t.labels, paths)
        val snapshot = copy()
        paths.reverse()
        assertEquals(t.paths, snapshot.paths)
        assertThrows(IllegalArgumentException::class.java) { copy() }
    }

    @Test fun rejectChangedBehaviorSnapshotBeforeEncoding() {
        val db = BundledSignatureDb.db
        val trial = RuntimeTrial()
        assertThrows(IllegalArgumentException::class.java) { trial.encodeBehavior(db.copy(version = 27L)) }
        assertThrows(IllegalArgumentException::class.java) {
            trial.encodeBehavior(db.copy(supercalls = db.supercalls.reversed()))
        }
    }

    private val skipped = InstrumentTargets.EndpointReader {
        InstrumentTargets.Endpoint(Quality.QUALITY_NOT_PLANNED, Transport.TRANSPORT_NONE)
    }

    @Test fun denyChangedOrderAndExcessRows() {
        val inputs = publicInstrumentTable()
        assertThrows(IllegalArgumentException::class.java) {
            InstrumentTargets(inputs.mappings.reversed(), inputs.threads)
        }
        val reader = InstrumentReader(inputs, mappings = { List(65) { inputs.mappings.first() } },
            threads = { emptyList() })
        assertThrows(IllegalArgumentException::class.java) { reader.read() }
    }

    private fun mixed(prefix: String, independent: Boolean): ByteArray {
        val maps = mutableListOf("1000-5000 rwxp 0 00:00 0",
            "5000-6000 r-xp 0 00:00 0 /sdcard/$prefix/libfrida-agent.so")
        if (independent) maps.add("7000-8000 r-xp 0 00:00 0 /sdcard/$prefix/other.so")
        var reads = 0
        val trial = RuntimeTrial()
        val source = InstrumentProbeCollector({ maps }, {
            if (++reads == 1) listOf("gum-js-loop", prefix, "") else listOf("gmain", "gdbus")
        }, { emptyList() })
        val legacy = trial.observe(source).collect(input)
        val bytes = trial.encodeInstrument()
        val facts = trial.compareInstrument(bytes, legacy)
        var threadReads = 0
        val sdk = InstrumentReader(publicInstrumentTable(), skipped, { true }, { maps }, {
            if (++threadReads == 1) listOf("gum-js-loop", prefix, "") else listOf("gmain", "gdbus")
        })
        assertArrayEquals(bytes, sdk.read().data)
        assertEquals(2, threadReads)
        assertEquals(6, legacy.findings.size)
        assertEquals(if (independent) 1 else 2, facts.external)
        assertEquals(CollectorResult.Status.DEGRADED, legacy.status)
        assertThrows(IllegalStateException::class.java) {
            trial.compareInstrument(bytes, legacy.copy(findings = legacy.findings.map { it.copy(raw = emptyMap()) }))
        }
        return bytes
    }

    @Test fun caseAndNonAsciiPathsMatchTheOriginalObservation() {
        val table = publicInstrumentTable()
        val lines = table.mappings.mapIndexed { i, value ->
            val parent = if (i % 2 == 0) "sample" else "\u6837\u672c"
            "1000-2000 r-xp 0 00:00 0 /sdcard/$parent/${value.uppercase()}"
        }
        val trial = RuntimeTrial()
        trial.observe(InstrumentProbeCollector({ lines }, { emptyList() }, { emptyList() })).collect(input)
        val independent = InstrumentReader(table, skipped, { true }, { lines }, { emptyList() })
        assertArrayEquals(trial.encodeInstrument(), independent.read().data)
    }

    @Test fun preserveSharedOriginsWithoutPrivateStrings() {
        assertArrayEquals(mixed("first", false), mixed("second", false))
        mixed("third", true)
    }

    @Test fun initialFailureAndRecoveryStayDistinct() {
        var reads = 0
        val trial = RuntimeTrial()
        val source = InstrumentProbeCollector({
            if (++reads == 1) emptyList() else listOf("1000-2000 r-xp 0 00:00 0 /sdcard/fixture")
        }, { emptyList() }, { emptyList() })
        val result = trial.observe(source).collect(input)
        val facts = trial.compareInstrument(trial.encodeInstrument(), result)
        assertEquals(2, reads)
        var attempts = 0
        val sdk = InstrumentReader(publicInstrumentTable(), skipped, { true }, {
            if (++attempts == 1) throw SecurityException() else listOf("1000-2000 r-xp 0 00:00 0 /sdcard/fixture")
        }, { emptyList() })
        assertArrayEquals(trial.encodeInstrument(), sdk.read().data)
        assertEquals(2, attempts)
        assertEquals(1, facts.external)
        assertEquals(RuntimeFacts.Quality.UNAVAILABLE, facts.quality[0])
        assertEquals(RuntimeFacts.Quality.OK, facts.quality[2])
    }
}
