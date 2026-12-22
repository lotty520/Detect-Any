package com.detectany.collectors.screenshare

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Test the classifier independently of on-device display discovery.
 */
class VirtualDisplayClassifierTest {

    private fun snap(id: Int = 2, name: String?, self: Boolean = true, flags: Int = 0x1000) =
        VirtualDisplayClassifier.DisplaySnapshot(displayId = id, name = name, flags = flags, isSelf = self)

    private fun ctx(
        overlay: String? = null,
        adb: Boolean = false,
        routes: Set<String> = emptySet(),
    ) = VirtualDisplayClassifier.ClassifyContext(overlaySimulateSetting = overlay, adbPresent = adb, castRouteNames = routes)

    // Exercise all five classes.

    @Test
    fun shellOwnedByName() {
        val c = VirtualDisplayClassifier.classify(snap(name = "scrcpy"), ctx(adb = true))
        assertEquals(VirtualDisplayClassifier.DisplayClass.SHELL_OWNED, c.cls)
        assertTrue("SHELL_DISPLAY_NAMES" in c.chain.single())
    }

    @Test
    fun containerAppByInjectedPattern() {
        // Inject a container pattern without changing the production list.
        val c = VirtualDisplayClassifier.classify(
            snap(name = "DualSpace Display"),
            ctx(),
            containerPatterns = listOf(Regex("DualSpace")),
        )
        assertEquals(VirtualDisplayClassifier.DisplayClass.CONTAINER_APP, c.cls)
    }

    @Test
    fun legitCastByRouteCrossReference() {
        val c = VirtualDisplayClassifier.classify(snap(name = "Living Room TV"), ctx(routes = setOf("Living Room TV")))
        assertEquals(VirtualDisplayClassifier.DisplayClass.LEGIT_CAST_OEM, c.cls)
    }

    @Test
    fun devSimulateDoubleEvidence() {
        val c = VirtualDisplayClassifier.classify(snap(name = "Overlay #1"), ctx(overlay = "1080x1920/420"))
        assertEquals(VirtualDisplayClassifier.DisplayClass.DEV_SIMULATE, c.cls)
        assertTrue(c.chain.single().contains("corroborated by settings"))
    }

    @Test
    fun devSimulateNameOnly() {
        val c = VirtualDisplayClassifier.classify(snap(name = "Overlay #2"), ctx())
        assertEquals(VirtualDisplayClassifier.DisplayClass.DEV_SIMULATE, c.cls)
        assertTrue(c.chain.single().contains("name only"))
    }

    @Test
    fun unknownFallbackWithAdbContext() {
        val c = VirtualDisplayClassifier.classify(snap(name = "VD-42", flags = 0x2004), ctx(adb = true))
        assertEquals(VirtualDisplayClassifier.DisplayClass.UNKNOWN, c.cls)
        assertTrue(c.chain.any { it.contains("flags=0x2004") })
        assertTrue(c.chain.any { it.contains("USB debugging enabled") }) // Preserve context without attributing ownership.
    }

    // A concurrent casting route must not mask other displays.

    @Test
    fun castRouteDoesNotMaskShellDisplay() {
        // An unrelated cast session cannot override shell ownership.
        val c = VirtualDisplayClassifier.classify(snap(name = "scrcpy"), ctx(routes = setOf("Chromecast")))
        assertEquals(VirtualDisplayClassifier.DisplayClass.SHELL_OWNED, c.cls)
    }

    @Test
    fun multiDisplayIndependence() {
        // Classify simultaneous displays independently.
        val shell = VirtualDisplayClassifier.classify(snap(id = 2, name = "scrcpy", self = true), ctx())
        val overlay = VirtualDisplayClassifier.classify(snap(id = 3, name = "Overlay #1", self = false), ctx())
        assertEquals(VirtualDisplayClassifier.DisplayClass.SHELL_OWNED, shell.cls)
        assertEquals(VirtualDisplayClassifier.DisplayClass.DEV_SIMULATE, overlay.cls)
    }

    @Test
    fun legitClassNeverCompositeB() {
        // Only shell ownership can combine with ADB.
        assertFalse(VirtualDisplayClassifier.compositeShellControl(VirtualDisplayClassifier.DisplayClass.LEGIT_CAST_OEM, adbPresent = true))
        assertFalse(VirtualDisplayClassifier.compositeShellControl(VirtualDisplayClassifier.DisplayClass.UNKNOWN, adbPresent = true))
        assertFalse(VirtualDisplayClassifier.compositeShellControl(VirtualDisplayClassifier.DisplayClass.DEV_SIMULATE, adbPresent = true))
    }

    @Test
    fun compositeRequiresBothSignals() {
        assertTrue(VirtualDisplayClassifier.compositeShellControl(VirtualDisplayClassifier.DisplayClass.SHELL_OWNED, adbPresent = true))
        assertFalse(VirtualDisplayClassifier.compositeShellControl(VirtualDisplayClassifier.DisplayClass.SHELL_OWNED, adbPresent = false))
        assertFalse(VirtualDisplayClassifier.compositeShellControl(null, adbPresent = true))
    }
}
