package com.detectany.compat.platform.net

import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Compute pins in the format accepted by OkHttp.
 */
@OptIn(ExperimentalEncodingApi::class)
object SpkiPins {

    /** Hash the certificate public key information. */
    fun of(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        // Use a Base64 implementation compatible with API 24.
        return "sha256/" + Base64.Default.encode(digest)
    }

    /** Create a key store containing only the specified trust anchors. */
    fun anchorKeyStore(anchors: List<X509Certificate>): KeyStore {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null)
        anchors.forEachIndexed { index, cert ->
            ks.setCertificateEntry("detectany-anchor-$index", cert)
        }
        return ks
    }
}
