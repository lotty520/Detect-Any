package com.detectany.collectors.appfp

import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.SignatureEntries
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** Cover package names, certificate pins and content matches. */
class AppFingerprintMatcherTest {

    @Test
    fun spoofedPackageCaughtByDexStringFingerprint() {
        // Matching content with a modified package name.
        val entry = SignatureEntries.AppEntry(
            id = "app.sample",
            packageNames = listOf("org.example.manager"),
            dexStrings = listOf("sample", "MockMarker"),
            framework = "sample",
            confidence = Confidence.B,
            category = Finding.Category.ROOT_KERNEL,
        )
        val f = AppFingerprintMatcher.match(entry, "aaaaaa.bbbbbb.cccccc", certSha256Hex = null, presentStrings = setOf("sample", "MockMarker", "unrelated text"))
        assertEquals(Confidence.B, f?.confidence)
        assertTrue(f!!.detail.contains("double hit"))  // 2026-11-11 i18n: package + content double hit
    }

    @Test
    fun partialDexProbeNowMatchesUnderAnySemantics() {
        // Any sufficiently specific marker can corroborate the package.
        val entry = SignatureEntries.AppEntry(
            id = "x", packageNames = listOf("p"), dexStrings = listOf("a", "b"),
            framework = "m", confidence = Confidence.B, category = Finding.Category.ROOT_USERSPACE,
        )
        val hit = AppFingerprintMatcher.match(entry, "p", null, setOf("a"))
        assertEquals(Confidence.B, hit?.confidence)
        for (grade in Confidence.entries) {
            val pinned = entry.copy(confidence = grade, certPins = listOf("aa".repeat(32)))
            val result = AppFingerprintMatcher.match(pinned, "p", "aa".repeat(32), emptySet())
            assertEquals(if (grade == Confidence.C) Confidence.C else Confidence.B, result?.confidence)
        }
        // Keep a weak package result when content is absent.
        val miss = AppFingerprintMatcher.match(entry, "p", null, emptySet())
        assertEquals(Confidence.C, miss?.confidence)
        assertEquals("false", miss?.raw?.get("contentVerified"))
    }

    @Test
    fun certPinMatchUpgradesAndMismatchExcludes() {
        val entry = SignatureEntries.AppEntry(
            id = "app.signed", packageNames = listOf("org.example.signed"),
            certPins = listOf("aa".repeat(32)), dexStrings = listOf("libfixture"),
            framework = "signed", confidence = Confidence.B, category = Finding.Category.ROOT_USERSPACE,
        )
        val hit = AppFingerprintMatcher.match(entry, "org.example.signed", "AA".repeat(32), emptySet())
        assertEquals(Confidence.B, hit?.confidence)
        // Reject a matching name signed by another certificate.
        assertNull(AppFingerprintMatcher.match(entry, "org.example.signed", "ff".repeat(32), emptySet()))
    }

    @Test
    fun nameOnlyEntryIsWeak() {
        val entry = SignatureEntries.AppEntry(
            id = "x", packageNames = listOf("org.example.plain"),
            framework = "plain", confidence = Confidence.C, category = Finding.Category.ROOT_USERSPACE,
        )
        assertEquals(Confidence.C, AppFingerprintMatcher.match(entry, "org.example.plain", null, emptySet())?.confidence)
    }

    @Test fun emptyDefaultDoesNotQueryPackageManager() {
        var calls = 0
        val result = AppFingerprintCollector(packageQuery = { calls++; null }).collect(
            com.detectany.core.model.ScanInput(com.detectany.core.model.ScanTier.L2, 35, 35, null, null),
        )
        assertEquals(0, calls)
        assertEquals("not configured", result.meta["appFingerprints"])
        assertTrue(result.findings.isEmpty())
    }

    private fun assertTrue(b: Boolean) = kotlin.test.assertTrue(b)
}
