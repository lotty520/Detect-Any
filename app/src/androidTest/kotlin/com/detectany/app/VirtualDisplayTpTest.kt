package com.detectany.app

import android.content.Context
import android.hardware.display.DisplayManager
import android.provider.Settings
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.collectors.screenshare.VirtualDisplayClassifier
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Verify display evidence during an active virtual display session. Skip when no test display is
 * available.
 */
@RunWith(AndroidJUnit4::class)
class VirtualDisplayTpTest {

    private fun input() = ScanInput(ScanTier.L2, apiLevel = 35, targetSdk = 35, kernelRelease = "test", abi = "arm64-v8a")

    @Test
    fun liveScrcpyDisplayCollectedAsShellOwned() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val dm = ctx.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager
        val scrcpyDisplay = dm.displays.firstOrNull { it.name.equals("scrcpy", ignoreCase = true) }
        assumeTrue("scrcpy --new-display session not alive — TP test skipped", scrcpyDisplay != null)
        assertNotNull(scrcpyDisplay)

        // Verify classification through the full collector pipeline.
        val r = ScreenShareCollector(ctx).collect(input())
        assertEquals(CollectorResult.Status.OK, r.status)
        val vdFindings = r.findings.filter { it.ruleId.startsWith("screenshare.virtual_display") }
        assertTrue("expected virtual-display findings, got: ${r.findings.map { it.ruleId }}", vdFindings.isNotEmpty())
        val shell = vdFindings.first { it.raw["name"].equals("scrcpy", ignoreCase = true) }
        assertEquals("SHELL_OWNED", shell.raw["class"])
        assertTrue(shell.raw["chain"]!!.contains("SHELL_DISPLAY_NAMES"))

        // Composite B requires shell ownership and ADB evidence in the same scan.
        val adb = Settings.Global.getInt(ctx.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        assumeTrue("ADB posture not present (expected on emulator with scrcpy session)", adb)
        assertTrue(
            VirtualDisplayClassifier.compositeShellControl(
                VirtualDisplayClassifier.DisplayClass.SHELL_OWNED,
                adbPresent = adb,
            ),
        )

        // Legitimate and unknown displays must never trigger the composite finding.
        assertTrue(
            !VirtualDisplayClassifier.compositeShellControl(
                VirtualDisplayClassifier.DisplayClass.LEGIT_CAST_OEM,
                adbPresent = adb,
            ),
        )
    }
}
