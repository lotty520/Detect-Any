package com.detectany.feature.attestation

import com.detectany.compat.platform.net.GooglePins
import com.detectany.compat.platform.net.SecureChannel
import java.net.URL

/**
 * Fetch revocation data over the configured secure channel.
 */
object HttpCrlFetcher {

    private const val CONNECT_TIMEOUT_MS = 5_000L
    private const val READ_TIMEOUT_MS = 10_000L
    private const val MAX_BODY_BYTES = 1 shl 20 // Limit the response to 1 MB.

    private val channel: SecureChannel by lazy {
        SecureChannel.platformPinned(
            pins = GooglePins.forAndroidGoogleApis(),
            connectTimeoutMs = CONNECT_TIMEOUT_MS,
            readTimeoutMs = READ_TIMEOUT_MS,
        )
    }

    /** Return the body and caching metadata or propagate a fetch failure. */
    fun fetch(url: String): Pair<String, Long?> {
        // Only trust the configured host pins. Let the caller degrade when a connection fails.
        val endpoint = URL(url)
        require(endpoint.protocol == "https" && endpoint.host == GooglePins.HOST_ANDROID_GOOGLEAPIS) {
            "refusing CRL endpoint outside the pinned host: $endpoint"
        }
        val body = channel.getText(endpoint, accept = "application/json", maxBodyBytes = MAX_BODY_BYTES)
        return body.text to parseMaxAge(body.cacheControl)
    }

    /** Parse cache directives with the configured precedence. */
    internal fun parseMaxAge(header: String?): Long? {
        if (header.isNullOrBlank()) return null
        val directives = header.split(',').map { it.trim().lowercase() }
        val pick = { key: String ->
            directives.firstOrNull { it.startsWith("$key=") }?.substringAfter('=')?.toLongOrNull()
        }
        return pick("s-maxage") ?: pick("max-age")
    }
}
