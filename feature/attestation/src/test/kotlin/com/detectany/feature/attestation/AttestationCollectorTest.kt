package com.detectany.feature.attestation

import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * 2026-12-14 审计修复回归面：C13 对「链可信但吊销检查未执行」的呈现。
 * 降级标注只走 status + meta，不产出 Finding（C 级 Finding 会与 attest.software_backed(B)
 * 同域共振 → 干净设备误定性）。
 */
class AttestationCollectorTest {

    private val input = ScanInput(ScanTier.L3, 35, 35, "6.1.75", "arm64-v8a")

    private fun description() = KeyDescriptionParser.KeyDescription(
        attestationVersion = 4,
        attestationSecurityLevel = KeyDescriptionParser.SecurityLevel.TRUSTED_ENVIRONMENT,
        keymasterVersion = 4,
        attestationChallenge = ByteArray(0),
        rootOfTrust = null,
        osVersion = null,
        osPatchLevel = null,
        vendorPatchLevel = null,
        bootPatchLevel = null,
        keySize = 256,
        attestationApplicationId = null,
    )

    private fun trustedWith(revocation: CrlStore.Revocation): CollectorResult =
        AttestationCollector(
            run = { AttestationService.Outcome.Trusted(description(), emptyList(), revocation) },
            timeoutMs = 5_000L,
        ).collect(input)

    @Test
    fun liveRevocationCheckKeepsOkStatus() {
        val r = trustedWith(CrlStore.Revocation(emptySet(), CrlStore.Source.LIVE))
        assertEquals(CollectorResult.Status.OK, r.status)
        assertEquals("trusted", r.meta["attest"])
        assertEquals("live", r.meta["crl"])
        assertNull(r.meta["crlNote"])
        assertTrue(r.findings.isEmpty())
    }

    @Test
    fun snapshotRevocationCheckIsDisclosedInMeta() {
        val r = trustedWith(CrlStore.Revocation(emptySet(), CrlStore.Source.SNAPSHOT, "fetch failed; using snapshot"))
        assertEquals(CollectorResult.Status.OK, r.status)
        assertEquals("snapshot", r.meta["crl"])
        assertEquals("fetch failed; using snapshot", r.meta["crlNote"])
    }

    @Test
    fun unavailableRevocationCheckIsDegradedNotSilentlyClean() {
        val r = trustedWith(CrlStore.Revocation(emptySet(), CrlStore.Source.UNAVAILABLE, "fetch failed (IOException); no snapshot"))
        assertEquals(CollectorResult.Status.DEGRADED, r.status)
        assertEquals("trusted", r.meta["attest"], "链本身的结论不变")
        assertEquals("unavailable", r.meta["crl"])
        assertEquals("fetch failed (IOException); no snapshot", r.meta["crlNote"])
        assertTrue(r.findings.isEmpty(), "降级标注不得变成计分项")
    }
}
