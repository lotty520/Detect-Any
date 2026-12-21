package com.detectany.feature.attestation

/**
 * Play Integrity client adapter. Deployment requires a configured service.
 */
class PlayIntegrityClient(
    /** Play services adapter supplied during assembly. */
    private val requestToken: (String) -> String?,
) {
    data class IntegrityResult(
        val token: String?,
        val error: String? = null,
    )

    /**
     * Request a Play Integrity token.
     * @param requestHash Server-provided hash bound to the session.
     * @return The token or null if Play services or connectivity is unavailable.
     */
    fun requestIntegrity(requestHash: String): IntegrityResult {
        val token = requestToken(requestHash)
            ?: return IntegrityResult(null, "Google Play services unavailable or offline")
        return IntegrityResult(token)
    }
}

/**
 * Decode the token on the application server and interpret the returned verdict.
 */
object PlayIntegrityServerDecoder {
    data class DecodedVerdict(
        val appIdRecognitionVerdict: String?,
        val deviceRecognitionVerdict: List<String>,
        val appLicensingVerdict: String?,
        val requestHashMatch: Boolean,
    )

    /**
     * Integration outline only. The backend needs the Google API client.
     */
    fun decodeSkeleton(): String = "Server-side decoding requires a Google API client. See developer.android.com/google/play/integrity"
}
