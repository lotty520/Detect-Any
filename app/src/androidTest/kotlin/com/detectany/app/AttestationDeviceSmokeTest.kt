package com.detectany.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.detectany.feature.attestation.AttestationClient
import com.detectany.feature.attestation.AttestationService
import com.detectany.feature.attestation.AttestationVerifier
import com.detectany.feature.attestation.CrlStore
import com.detectany.feature.attestation.KeyDescriptionParser
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exercise real device attestation. An unavailable trust anchor must only reduce coverage.
 */
@RunWith(AndroidJUnit4::class)
class AttestationDeviceSmokeTest {

    @Test
    fun realAttestationInitiatesAndChainParses() {
        val client = AttestationClient()
        try {
            val result = client.attest()
            assertNotNull("The emulator should support attestation", result)
            val parsed = KeyDescriptionParser.parseFirstFromChain(result!!.chain)
            assertNotNull("Expected a parseable attestation extension in the real chain", parsed)
            assertTrue(
                "The challenge should match",
                parsed!!.second.attestationChallenge.contentEquals(result.challenge),
            )
            val desc = parsed.second
            assertTrue("P-256 keySize", desc.keySize == 256)
            if (desc.hardwareBacked && android.os.Build.VERSION.SDK_INT >= 29) {
                assertNotNull("hardware RootOfTrust", desc.rootOfTrust)
                assertNotNull("hardware OS patch", desc.osPatchLevel)
            }
            desc.attestationApplicationId?.let {
                val context = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
                assertTrue(context.packageName in it.packageNames)
            }
        } finally {
            client.cleanup()
        }
    }

    @Test
    fun serviceEndToEndGraciousWithoutAnchors() {
        val context = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val service = AttestationService(
            ownPackageName = context.packageName,
            ownSignerDigest = { com.detectany.selfguard.SelfGuardService.computeSignatureDigest(context) },
            verifier = AttestationVerifier(emptyList()), // No production anchors in this fixture.
            crl = CrlStore(fetcher = { error("offline") }),
            firstApiLevel = { 35 }, // Exercise the launch API 26+ path.
        )
        val out = service.run()
        // Missing anchors must produce a degraded result.
        assertTrue("Expected a degraded result without a false positive: $out", out is AttestationService.Outcome.Degraded)
        assertTrue(
            (out as AttestationService.Outcome.Degraded).reason.contains("anchors") ||
                out.reason.contains("unavailable") ||
                out.reason.contains("rejected"),
        )
    }
}
