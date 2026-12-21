package com.detectany.collectors.behaviorcheck

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Include truncated thread names and services hosted by other apps. */
class AutomationMatchingTest {

    private val known = setOf(
        "org.autojs.autojs", "com.arlosoft.macrodroid", "com.touchsprite.android",
        "com.example.easyclick", "ieasyclick.app",
    )
    private val markers = setOf("uiautomator", "appium")

    @Test
    fun knownPackagesHit() {
        // Automation tool with a variable package name.
        assertTrue(AutomationMatching.isKnownAutomation("org.autojs.autojs/.Service", known, markers))
        assertTrue(AutomationMatching.isKnownAutomation("com.touchsprite.android/org.autojs.ApiService", known, markers))
    }

    @Test
    fun componentMarkersCatchArbitraryTestPackages() {
        // Embedded UI Automator service.
        assertTrue(AutomationMatching.isKnownAutomation("com.example.mytest/androidx.test.uiautomator.UiAutomatorService", known, markers))
        assertTrue(AutomationMatching.isKnownAutomation("io.appium.uiautomator2.server/.server.AccessibilityService", known, markers))
    }

    @Test
    fun oemAndNormalServicesNotFlagged() {
        // Legitimate Xiaomi CarWith service.
        assertFalse(AutomationMatching.isKnownAutomation("com.miui.carlink/com.carwith.common.accessibility.FocusAccessibilityService", known, markers))
        assertFalse(AutomationMatching.isKnownAutomation("com.android.settings/.accessibility.accessibilitymenu.AccessibilityMenuService", known, markers))
        // The collector separately handles unknown packages.
        assertFalse(AutomationMatching.isKnownAutomation("processor.harmonizerx.assembler/processor.harmonizerx.assembler.psszinjixsbadbvpjaj", known, markers))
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
