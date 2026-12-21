package com.detectany.feature.attestation

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Test response parsing separately from certificate verification.
 */
class HttpCrlFetcherTest {

    @Test
    fun maxAgeParsing() {
        assertNull(HttpCrlFetcher.parseMaxAge(null))
        assertNull(HttpCrlFetcher.parseMaxAge(""))
        assertNull(HttpCrlFetcher.parseMaxAge("no-store"))
        assertEquals(3600L, HttpCrlFetcher.parseMaxAge("public, max-age=3600"))
        assertEquals(86400L, HttpCrlFetcher.parseMaxAge("max-age=600, s-maxage=86400"))
        assertEquals(0L, HttpCrlFetcher.parseMaxAge("max-age=0"))
        assertTrue(HttpCrlFetcher.parseMaxAge("max-age=abc") == null, "Ignore malformed entries safely")
    }

    @Test
    fun endpointsOutsideThePinnedHostAreRefusedBeforeAnyNetwork() {
        // Host pins apply only to the configured endpoint.
        for (url in listOf(
            "https://example.com/attestation/status",
            "http://android.googleapis.com/attestation/status",
            "https://android.googleapis.com.example.com/attestation/status",
        )) {
            val e = assertFailsWith<IllegalArgumentException> { HttpCrlFetcher.fetch(url) }
            assertTrue(e.message.orEmpty().contains("outside the pinned host"), "$url → $e")
        }
    }
}
