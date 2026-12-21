package com.detectany.collectors.virtualenv

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Test real emulator and stock firmware build shapes. */
class EmulatorMatchingTest {

    @Test
    fun emulatorFingerprintsHit() {
        // Preserve multiple matches in the same virtual build.
        assertEquals(
            listOf("sdk_gphone", "ranchu"),
            EmulatorMatching.buildPatternHits(
                fingerprint = "google/sdk_gphone64_x86_64/emu64xa:15/APBX.250105.002/12838543:user/release-keys",
                model = "sdk_gphone64_x86_64",
                product = "emu64xa",
                hardware = "ranchu",
            ),
        )
        assertEquals(listOf("ranchu"), EmulatorMatching.buildPatternHits("a/b/c:d/e/1", "Pixel 8", "husky", "ranchu"))
    }

    @Test
    fun realDevicesDoNotHit() {
        // Pixel 4
        assertTrue(
            EmulatorMatching.buildPatternHits(
                fingerprint = "google/flame/flame:13/TQ3A.230901.001/10750268:user/release-keys",
                model = "Pixel 4", product = "flame", hardware = "flame",
            ).isEmpty(),
        )
        // Stock HyperOS device.
        assertTrue(
            EmulatorMatching.buildPatternHits(
                fingerprint = "Redmi/23124RN87C_global/23124RN87C:15/HKCNVEXM/user/release-keys",
                model = "23124RN87C", product = "23124RN87C", hardware = "qcom",
            ).isEmpty(),
        )
        // A generic boot image does not imply a generic main fingerprint.
        assertTrue(
            EmulatorMatching.buildPatternHits(
                fingerprint = "HUAWEI/TAS-AL00/HWTAS:12/HUAWEITAS-AL00/109:user/release-keys",
                model = "TAS-AL00", product = "TAS-AL00", hardware = "kirin990",
            ).isEmpty(),
        )
    }

    @Test
    fun cuttlefishForms() {
        // Long and short Cuttlefish identifiers have different matching rules.
        assertTrue(EmulatorMatching.cuttlefishHit(product = "cutf_cvd", device = "cvd_10_phone"))
        assertTrue(EmulatorMatching.cuttlefishHit(product = "cvd", device = "cvd"))
        // Require exact matches for the short cvd token.
        assertFalse(EmulatorMatching.cuttlefishHit(product = "SomeCvdPro", device = "mi8953"))
        // Physical device control.
        assertFalse(EmulatorMatching.cuttlefishHit(product = "flame", device = "flame"))
        assertFalse(EmulatorMatching.cuttlefishHit(product = "23124RN87C", device = "evergo"))
    }
}
