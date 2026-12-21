package com.detectany.compat.platform.net

import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetSocketAddress
import java.net.URL
import java.security.KeyStore
import java.security.Provider
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Bounded TLS channel. The host application supplies the Android provider.
 */
class SecureChannel private constructor(
    /** Null selects platform trust. */
    anchorStore: KeyStore?,
    pins: Map<String, List<String>>,
    private val provider: Provider?,
    private val connectTimeoutMs: Long,
    private val readTimeoutMs: Long,
) {
    val trustManager: X509TrustManager
    val sslSocketFactory: SSLSocketFactory

    init {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(anchorStore)
        trustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val ctx = if (provider != null) SSLContext.getInstance("TLS", provider) else SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(trustManager), SecureRandom())
        sslSocketFactory = ctx.socketFactory
    }

    /** Explicit anchors replace the platform trust store. */
    constructor(
        trustAnchors: List<X509Certificate>,
        pins: Map<String, List<String>> = emptyMap(),
        provider: Provider? = null,
        connectTimeoutMs: Long = 10_000,
        readTimeoutMs: Long = 15_000,
    ) : this(
        SpkiPins.anchorKeyStore(trustAnchors.also { require(it.isNotEmpty()) { "At least one trust anchor is required" } }),
        pins,
        provider,
        connectTimeoutMs,
        readTimeoutMs,
    )

    private val certificatePinner: CertificatePinner = pins.entries.fold(CertificatePinner.Builder()) { b, (host, hostPins) ->
        hostPins.fold(b) { bb, pin -> bb.add(host, pin) }
    }.build()

    /** Reuse the client across requests to retain the connection pool. */
    private val sharedClient: OkHttpClient by lazy { buildClient() }

    private fun buildClient(): OkHttpClient = OkHttpClient.Builder()
        .sslSocketFactory(sslSocketFactory, trustManager)
        .certificatePinner(certificatePinner)
        .connectTimeout(connectTimeoutMs, TimeUnit.MILLISECONDS)
        .readTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
        // Apply one deadline across the call. Read timeouts alone allow slow trickle responses.
        .callTimeout(connectTimeoutMs + readTimeoutMs, TimeUnit.MILLISECONDS)
        .build()

    fun newClient(): OkHttpClient = buildClient()

    /**
     * Fetch a bounded response body and propagate transport failures.
     */
    fun getText(url: URL, accept: String = "application/json", maxBodyBytes: Int): HttpBody {
        val request = Request.Builder().url(url).header("Accept", accept).build()
        sharedClient.newCall(request).execute().use { response ->
            require(response.isSuccessful) { "HTTP ${response.code}" }
            val bytes = response.body?.byteStream()?.use { BoundedRead.readUpTo(it, maxBodyBytes + 1) } ?: ByteArray(0)
            require(bytes.size <= maxBodyBytes) { "body exceeds ${maxBodyBytes / 1024}KB cap" }
            return HttpBody(String(bytes, Charsets.UTF_8), response.header("Cache-Control"))
        }
    }

    /**
     * Inspect socket negotiation independently of the HTTP client.
     */
    fun negotiate(host: String, port: Int, timeoutMs: Int = connectTimeoutMs.toInt()): String {
        val raw = sslSocketFactory.createSocket()
        require(raw is SSLSocket) { "The socket factory did not return an SSLSocket" }
        raw.use { socket ->
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.startHandshake()
            return socket.session.protocol
        }
    }

    /** Convenience overload. */
    fun negotiate(url: URL): String = negotiate(url.host, url.port.takeIf { it != -1 } ?: url.defaultPort)

    companion object {
        /**
         * Use platform trust and host-scoped SPKI pins.
         */
        fun platformPinned(
            pins: Map<String, List<String>>,
            provider: Provider? = null,
            connectTimeoutMs: Long = 10_000,
            readTimeoutMs: Long = 15_000,
        ): SecureChannel = SecureChannel(null, pins, provider, connectTimeoutMs, readTimeoutMs)
    }
}

/** Configuration for bounded HTTP reads. */
data class HttpBody(val text: String, val cacheControl: String?)
