package com.detectany.collectors.screenshare

import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Frame
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Panel
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Route
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Video
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import java.io.IOException
import kotlin.test.*

class ScreenSignalsTest {
    private val row = "000: 000 000 000 000 01 100 "
    private fun read(value: String) = ScreenEndpoints.read(28, 35) { value.byteInputStream() }

    @Test fun gateAndExactFields() {
        var attempts = 0
        for (api in listOf(29, 35)) {
            assertEquals(Access.UNAVAILABLE, ScreenEndpoints.read(api, 35) { attempts++; error("closed") }.access)
        }
        assertEquals(0, attempts)
        assertEquals(Access.UNAVAILABLE, ScreenEndpoints.read(28, 35) { throw IOException("private") }.access)
        assertEquals(Access.UNKNOWN, read("").access)
        for (path in listOf("@scrcpy_", "/tmp/scrcpy_test", "other@scrcpy_x", "not @scrcpy_x")) {
            assertEquals(0, read(row + path).count)
        }
        val signals = ScreenSignals()
        signals.endpoints { read(row + "@scrcpy_test\n" + row + "@scrcpy_other") }
        assertEquals("2", signals.result().meta["screen.endpoints"])
        assertEquals(Confidence.C, signals.result().findings.single().confidence)
    }

    @Test fun boundedReadsDiscardPartialPositives() {
        val positive = row + "@scrcpy_test\n"
        for (delta in -1..1) {
            val expected = if (delta > 0) Access.TRUNCATED else Access.COMPLETE
            val line = positive + "x".repeat(ScreenEndpoints.LINE + delta)
            val rows = positive + "a\n".repeat(ScreenEndpoints.LINES - 1 + delta)
            val bytes = positive + ("x".repeat(1023) + "\n").repeat(255) +
                "x".repeat(1024 - positive.length + delta)
            for (data in listOf(line, rows, bytes)) {
                val result = read(data)
                assertEquals(expected, result.access)
                assertEquals(if (delta > 0) 0 else 1, result.count)
            }
        }
    }

    @Test fun returnedFailuresAndExceptionsBlockTheWholeCollector() {
        val signals = ScreenSignals()
        signals.recording(RecordingSnapshot(RecordingState.UNAVAILABLE))
        signals.endpoints { Endpoints(Access.UNAVAILABLE) }
        for (key in listOf("debug", "touch", "display", "input", "apps")) {
            signals.channel(key) { throw SecurityException("private") }
        }
        val result = signals.result()
        assertEquals(CollectorResult.Status.BLOCKED, result.status)
        assertTrue(result.findings.isEmpty())
        assertEquals(setOf("UNAVAILABLE"), result.meta.values.toSet())
        assertEquals("UNAVAILABLE", result.meta["screen.route"])
        assertEquals("UNAVAILABLE", result.meta["screen.pointer"])
        assertNull(result.meta["screen.endpoints"])
        assertNull(result.meta["screen.displays"])
    }

    @Test fun contextAndDerivedFieldsCannotMaskFailedScreenSamples() {
        val missing = Frame(null, null, Video(Route.UNAVAILABLE))
        val signals = ScreenSignals()
        signals.recording(RecordingSnapshot(RecordingState.UNSUPPORTED))
        signals.channel("debug") { mapOf("appDebuggable" to "true") to emptyList() }
        signals.channel("touch") { mapOf("inputEvents" to "0") to emptyList() }
        signals.channel("display") { VirtualDisplayClassifier.compare(missing, missing) }
        signals.channel("input") { error("private") }
        signals.endpoints { ScreenEndpoints.read(35, 35) { error("gated") } }
        signals.channel("apps") { mapOf("screen.apps" to "NOT_CONFIGURED") to emptyList() }
        val result = signals.result(mapOf("screen.displayEvents" to "ACTIVE", "screen.displayAdded" to "1"))
        assertEquals(CollectorResult.Status.BLOCKED, result.status)
        assertEquals("UNAVAILABLE", result.meta["screen.route"])
        assertEquals("UNAVAILABLE", result.meta["screen.display"])
        assertNull(result.meta["screen.displays"])
        assertNull(result.meta["screen.endpoints"])
        assertTrue(result.findings.isEmpty())
    }

    @Test fun oneCompleteNegativeReadingKeepsTheCollectorAvailable() {
        fun verify(sample: ScreenSignals.() -> Unit): CollectorResult {
            val signals = ScreenSignals()
            signals.channel("touch") { error("private") }
            signals.sample()
            val result = signals.result()
            assertEquals(CollectorResult.Status.OK, result.status, result.meta.toString())
            assertTrue(result.findings.isEmpty())
            return result
        }
        verify { recording(RecordingSnapshot(RecordingState.NOT_VISIBLE)) }
        verify {
            channel("input") { mapOf("screen.input" to "NONE", "screen.pointer" to "INSUFFICIENT") to emptyList() }
        }
        val endpoints = verify { endpoints { Endpoints(Access.COMPLETE, 0) } }
        assertEquals("0", endpoints.meta["screen.endpoints"])
        val route = Frame(null, null, Video(Route.DEFAULT))
        val displays = Frame(listOf(Panel(0, null)), 0, Video(Route.UNAVAILABLE))
        verify { channel("display") { VirtualDisplayClassifier.compare(route, route) } }
        val result = verify { channel("display") { VirtualDisplayClassifier.compare(displays, displays) } }
        assertEquals("0", result.meta["screen.displays"])
    }

    @Test fun limitationsAloneAreNotExecutionFailures() {
        val signals = ScreenSignals()
        signals.recording(RecordingSnapshot(RecordingState.UNSUPPORTED))
        signals.endpoints { Endpoints(Access.TRUNCATED) }
        signals.channel("input") { mapOf("screen.input" to "UNKNOWN", "screen.pointer" to "UNKNOWN") to emptyList() }
        signals.channel("apps") { mapOf("screen.apps" to "NOT_CONFIGURED") to emptyList() }
        val result = signals.result()
        assertEquals(CollectorResult.Status.OK, result.status)
        assertTrue(result.findings.isEmpty())
        assertNull(result.meta["screen.endpoints"])
    }

    @Test fun anIndependentFindingSurvivesFailedScreenSamples() {
        val signals = ScreenSignals()
        signals.recording(RecordingSnapshot(RecordingState.UNAVAILABLE))
        signals.endpoints { throw SecurityException("private") }
        val matches = remoteApps(mapOf("org.example.remote" to "fixture"), { true }) { null }
        signals.channel("apps") { mapOf("screen.apps" to "1") to matches }
        val result = signals.result()
        assertEquals(CollectorResult.Status.OK, result.status)
        assertEquals(matches.single(), result.findings.single())
        assertEquals("UNAVAILABLE", result.meta["screen.recording"])
        assertEquals("UNAVAILABLE", result.meta["screen.endpoint"])
    }

    @Test fun independentChannelsAndFrozenRecording() {
        val signals = ScreenSignals()
        signals.channel("input") { error("private") }
        assertEquals(CollectorResult.Status.BLOCKED, signals.result().status)
        signals.recording(RecordingSnapshot(RecordingState.VISIBLE))
        signals.endpoints { throw SecurityException("private") }
        val result = signals.result()
        assertEquals(CollectorResult.Status.OK, result.status)
        assertEquals("VISIBLE", result.meta["screen.recording"])
        assertEquals("UNAVAILABLE", result.meta["screen.endpoint"])
        assertNull(result.meta["screen.endpoints"])
        assertFalse(result.toString().contains("private"))
        assertEquals(Confidence.C, result.findings.single().confidence)
        assertEquals(mapOf("stateVisible" to "true"), result.findings.single().raw)
        for (state in RecordingState.entries.filterNot { it == RecordingState.VISIBLE }) {
            assertTrue(ScreenSignals().apply { recording(RecordingSnapshot(state)) }.result().findings.isEmpty())
        }
    }

    @Test fun exactComponentsAndUnavailableSettings() {
        val pkg = "org.example.remote"
        assertTrue(remoteApps(emptyMap(), { error("unexpected") }, { error("unexpected") }).isEmpty())
        fun match(value: String?) = remoteApps(mapOf(pkg to "fixture"), { true }) { value }.single()
        assertEquals(Confidence.B, match("bad:$pkg/.Access").confidence)
        assertEquals(Confidence.B, match("$pkg/$pkg.Service").confidence)
        assertEquals(Confidence.C, match("$pkg.extra/.Access:org.other/$pkg.Service").confidence)
        assertEquals("NOT_LISTED", match("$pkg.extra/.Access").raw["accessibility"])
        for (v in listOf(null, "", "broken", "$pkg/", "$pkg/invalid/service")) {
            assertEquals("UNKNOWN", match(v).raw["accessibility"])
        }
        val failure = remoteApps(mapOf(pkg to "fixture"), { true }) { throw SecurityException() }.single()
        assertEquals("UNKNOWN", failure.raw["accessibility"])
        assertEquals(Confidence.C, failure.confidence)
    }
}
