package com.detectany.collectors.behaviorcheck

import com.detectany.core.model.Confidence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AccessibilityEvidenceTest {
    private val profile = AccessibilityEvidence.Profile(0x1 or 0x20, -1, 2, canTakeScreenshot = true)

    @Test fun exactComponentsDoNotBorrowCapabilitiesOrChangeGrades() {
        val result = AccessibilityEvidence.collect(
            { "x/.Reader:x/x.Reader:x/.reader:org.example.trusted/.Service:invalid:" },
            { mapOf("x/x.Reader" to profile, "y/y.Other" to profile) },
            policy = AccessibilityPolicy(allowlist = setOf("org.example.trusted")),
        )
        val (reader, other) = result.findings
        assertEquals(2, result.findings.size)
        assertEquals(reader.ruleId, other.ruleId)
        assertEquals("automation.unknown.x", reader.ruleId)
        assertEquals(Confidence.C, reader.confidence)
        assertEquals("x/x.Reader", reader.raw["component"])
        assertEquals("true", reader.raw["canRetrieveWindowContent"])
        assertEquals("true", reader.raw["canPerformGestures"])
        assertEquals("true", reader.raw["canTakeScreenshot"])
        assertEquals("0xffffffff", reader.raw["eventTypes"])
        assertEquals("limited (2)", reader.raw["packageScope"])
        assertEquals("unknown", other.raw["serviceInfo"])
        assertFalse(other.raw.containsKey("canPerformGestures"))
    }

    @Test fun knownServiceAndOlderApi() {
        val finding = AccessibilityEvidence.collect(
            { "org.example.runner/.Service" },
            { mapOf("org.example.runner/org.example.runner.Service" to AccessibilityEvidence.Profile(0, 1, 0, null)) },
            policy = AccessibilityPolicy(knownPackages = setOf("org.example.runner")),
        ).findings.single()
        assertEquals(Confidence.B, finding.confidence)
        assertEquals("false", finding.raw["canPerformGestures"])
        assertEquals("unsupported", finding.raw["canTakeScreenshot"])
        assertEquals("all", finding.raw["packageScope"])
        assertEquals("0x1", finding.raw["eventTypes"])
    }

    @Test fun missingServiceInfoDoesNotEraseEnabledState() {
        val result = AccessibilityEvidence.collect(
            { "x/.Runner" }, { throw SecurityException() },
            policy = AccessibilityPolicy(componentMarkers = setOf("runner")),
        )
        assertFalse(result.settingsUnavailable)
        assertEquals(Confidence.B, result.findings.single().confidence)
        assertEquals("unknown", result.findings.single().raw["serviceInfo"])
    }

    @Test fun withoutLocalListsSystemServicesDoNotCreateFindings() {
        val result = AccessibilityEvidence.collect(
            { "a/.Menu:b/.Reader" },
            { mapOf("a/a.Menu" to profile.copy(systemApp = true), "b/b.Reader" to profile) },
        )
        assertEquals("automation.unknown.b", result.findings.single().ruleId)
    }

    @Test fun unavailableSettingsDifferFromEmptySettings() {
        val unavailable = AccessibilityEvidence.collect({ throw SecurityException() }, { error("unexpected") })
        assertTrue(unavailable.settingsUnavailable)
        assertTrue(unavailable.findings.isEmpty())
        val empty = AccessibilityEvidence.collect({ null }, { error("unexpected") })
        assertFalse(empty.settingsUnavailable)
        assertTrue(empty.findings.isEmpty())
    }
}
