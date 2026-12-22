package com.detectany.collectors.behaviorcheck

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Include truncated thread names and services hosted by other apps. */
class AutomationMatchingTest {

    private val known = setOf("org.example.runner", "org.example.embedded")
    private val markers = setOf("mockdriver", "fixturebot")

    @Test
    fun knownPackagesHit() {
        // Automation tool with a variable package name.
        assertTrue(AutomationMatching.isKnownAutomation("org.example.runner/.Service", known, markers))
        assertTrue(AutomationMatching.isKnownAutomation("org.example.embedded/org.example.ApiService", known, markers))
    }

    @Test
    fun componentMarkersCatchArbitraryTestPackages() {
        assertTrue(AutomationMatching.isKnownAutomation("org.example.mytest/org.example.MockDriverService", known, markers))
        assertTrue(AutomationMatching.isKnownAutomation("org.example.fixturebot2/.server.AccessibilityService", known, markers))
    }

    @Test
    fun oemAndNormalServicesNotFlagged() {
        // Legitimate vendor service.
        assertFalse(AutomationMatching.isKnownAutomation("org.example.car/.FocusAccessibilityService", known, markers))
        assertFalse(AutomationMatching.isKnownAutomation("org.example.settings/.AccessibilityMenuService", known, markers))
        // The collector separately handles unknown packages.
        assertFalse(AutomationMatching.isKnownAutomation("org.example.unknown/.Obfuscated", known, markers))
    }

    @Test
    fun instrumentationThreadForms() {
        // AndroidX runner names may be truncated to Instrumentation.
        assertTrue(AutomationMatching.isInstrumentationThread("Instrumentation"))
        assertTrue(AutomationMatching.isInstrumentationThread("instrumentation"))
        // Retain the legacy thread prefix.
        assertTrue(AutomationMatching.isInstrumentationThread("Instr: androidx.t"))
        // Ignore ordinary threads.
        assertFalse(AutomationMatching.isInstrumentationThread("RenderThread"))
        assertFalse(AutomationMatching.isInstrumentationThread("instrumentation-worker-x")) // Avoid matching arbitrary longer names.
    }
}
