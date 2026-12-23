package com.detectany.collectors.screenshare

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
