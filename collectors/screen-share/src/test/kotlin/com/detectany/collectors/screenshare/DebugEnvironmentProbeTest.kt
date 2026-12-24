package com.detectany.collectors.screenshare

import com.detectany.core.model.PowerSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DebugEnvironmentProbeTest {
    // DBG-FR-001: a managed connection does not establish an ADB session.
    @Test fun managedConnectionSurvivesIndependentSettingFailuresAtApiBoundaries() {
        for (api in listOf(24, 29, 30, 35)) {
            for (attached in listOf(true, false, null)) {
                val reads = mutableListOf<String>()
                val sample = DebugEnvironmentProbe.sample(api, { 2 }, { false }, { attached }) { key ->
                    reads += key
                    if (key == "adb_enabled") throw SecurityException("denied")
                    1
                }
                assertEquals(if (api >= 30) 1 else 0, reads.count { it == "adb_wifi_enabled" })
                assertEquals(if (api >= 30) true else null, sample.wirelessDebuggingEnabled)
                assertTrue(sample.developerModeEnabled == true)
                assertNull(sample.usbDebuggingEnabled)
                assertEquals(PowerSource.USB, sample.powerSource)
                assertEquals(false, sample.appDebuggable)
                assertEquals(attached, sample.debuggerAttached)
                assertNull(sample.adbConnected)
                assertNull(sample.adbAuthorized)
            }
            val failed = DebugEnvironmentProbe.sample(api, debugger = { error("unavailable") }) { 1 }
            assertNull(failed.debuggerAttached)
            assertEquals(true, failed.usbDebuggingEnabled)
        }
    }

    @Test fun switchesAreIndependentAndReadOnce() {
        val keys = mutableListOf<String>()
        val sample = DebugEnvironmentProbe.sample(35) { key ->
            keys.add(key)
            if (key == "adb_enabled") throw SecurityException("masked")
            1
        }
        assertEquals(listOf("development_settings_enabled", "adb_enabled", "adb_wifi_enabled"), keys)
        assertEquals(true, sample.developerModeEnabled)
        assertNull(sample.usbDebuggingEnabled)
        assertEquals("unknown", sample.toMeta()["adbEnabled"])
        assertEquals(true, sample.wirelessDebuggingEnabled)
    }

    @Test fun zeroMissingAndInvalidValuesAreNotNegativeObservations() {
        for (value in listOf(-1, 0, 2, Int.MAX_VALUE)) {
            val sample = DebugEnvironmentProbe.sample(35) { value }
            assertTrue(sample.toMeta().values.all { it.equals("unknown", ignoreCase = true) })
        }
    }

    @Test fun wirelessReadIsVersionGated() {
        val keys = mutableListOf<String>()
        val old = DebugEnvironmentProbe.sample(29) { key ->
            keys.add(key)
            1
        }
        assertEquals(listOf("development_settings_enabled", "adb_enabled"), keys)
        assertEquals(true, old.usbDebuggingEnabled)
        assertNull(old.wirelessDebuggingEnabled)
        assertEquals(true, DebugEnvironmentProbe.sample(30) { 1 }.wirelessDebuggingEnabled)
    }

    @Test fun powerAndAppFlagsCannotEstablishAdbOrAuthorization() {
        for ((plugged, source) in listOf(
            0 to PowerSource.NONE, 1 to PowerSource.AC, 2 to PowerSource.USB,
            4 to PowerSource.WIRELESS, 8 to PowerSource.DOCK, -1 to PowerSource.UNKNOWN,
            3 to PowerSource.UNKNOWN, 99 to PowerSource.UNKNOWN, null to PowerSource.UNKNOWN,
        )) {
            val sample = DebugEnvironmentProbe.sample(35, { plugged }, { true }, { false }) { 1 }
            assertEquals(source, sample.powerSource)
            assertEquals(source.name, sample.toMeta()["powerSource"])
            assertEquals(true, sample.appDebuggable)
            assertEquals(false, sample.debuggerAttached)
            assertNull(sample.adbConnected)
            assertNull(sample.adbAuthorized)
        }
    }

    @Test fun dockRequiresAndroid13() {
        assertEquals(PowerSource.UNKNOWN, DebugEnvironmentProbe.sample(32, { 8 }) { 0 }.powerSource)
        assertEquals(PowerSource.DOCK, DebugEnvironmentProbe.sample(33, { 8 }) { 0 }.powerSource)
    }

    @Test fun isolatedReadFailuresKeepIndependentObservations() {
        val sample = DebugEnvironmentProbe.sample(
            35, { throw SecurityException() }, { throw IllegalStateException() }, { true },
        ) { if (it == "adb_enabled") 1 else 0 }
        assertEquals(PowerSource.UNKNOWN, sample.powerSource)
        assertNull(sample.appDebuggable)
        assertEquals(true, sample.debuggerAttached)
        assertEquals(true, sample.usbDebuggingEnabled)
        assertNull(sample.adbConnected)
    }
}
