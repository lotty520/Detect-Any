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
 * 安全网络通道（design.md D7 / 任务 1.4）：
 * - 自有信任锚（仅信任显式提供的证书，不使用系统信任库）—— 主构造
 * - SPKI pinning（按主机钉住公钥摘要）
 * - 可注入 TLS Provider（Android 侧由 app 注入 GMS Conscrypt Provider——不内置
 *   conscrypt AAR：其 2.5.2 so 为 4KB 对齐，被 16KB 门禁拦截不可发布）
 * - 平台信任库 + SPKI pinning —— [platformPinned]（2026-12-14）：用于对方处于公共
 *   WebPKI 体系内的固定主机（如 Google 的吊销列表端点）。此场景自带锚反而更脆：
 *   Google 下发的是交叉签名的根（GTS Root R4 ← GlobalSign Root CA），纯 GTS 自签锚
 *   建不了链。路径验证交还平台，信任面收窄由 pin 承担——非被 pin 的 CA 签发的链一律握手失败。
 *
 * 本类保持纯 JVM：Provider 的选择与安装是宿主(app)的责任。
 */
class SecureChannel private constructor(
    /** null = 平台信任库 */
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

    /** 自有信任锚形态：仅信任 [trustAnchors]，不使用系统信任库。 */
    constructor(
        trustAnchors: List<X509Certificate>,
        pins: Map<String, List<String>> = emptyMap(),
        provider: Provider? = null,
        connectTimeoutMs: Long = 10_000,
        readTimeoutMs: Long = 15_000,
    ) : this(
        SpkiPins.anchorKeyStore(trustAnchors.also { require(it.isNotEmpty()) { "至少提供一个信任锚" } }),
        pins,
        provider,
        connectTimeoutMs,
        readTimeoutMs,
    )

    private val certificatePinner: CertificatePinner = pins.entries.fold(CertificatePinner.Builder()) { b, (host, hostPins) ->
        hostPins.fold(b) { bb, pin -> bb.add(host, pin) }
    }.build()

    /** [getText] 复用的长生命周期客户端（newClient() 每次新建连接池/调度线程，不适合逐次调用）。 */
    private val sharedClient: OkHttpClient by lazy { buildClient() }

    private fun buildClient(): OkHttpClient = OkHttpClient.Builder()
        .sslSocketFactory(sslSocketFactory, trustManager)
        .certificatePinner(certificatePinner)
        .connectTimeout(connectTimeoutMs, TimeUnit.MILLISECONDS)
        .readTimeout(readTimeoutMs, TimeUnit.MILLISECONDS)
        // 整次调用的总预算：connect/read 超时管不住「慢滴流」式响应
        .callTimeout(connectTimeoutMs + readTimeoutMs, TimeUnit.MILLISECONDS)
        .build()

    fun newClient(): OkHttpClient = buildClient()

    /**
     * GET 并有界读取响应体文本（不依赖 API 33 的 readNBytes）。
     * 非 2xx / 超 [maxBodyBytes] → IllegalArgumentException；网络与 TLS 失败抛 OkHttp 原异常。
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
     * 原生 SSLSocket 协商探测：返回协商出的协议名（如 "TLSv1.3"）。
     * 用于在目标设备上直接验证 TLS 1.3 能力（Android 7 验证用）。
     */
    fun negotiate(host: String, port: Int, timeoutMs: Int = connectTimeoutMs.toInt()): String {
        val raw = sslSocketFactory.createSocket()
        require(raw is SSLSocket) { "factory 未产出 SSLSocket" }
        raw.use { socket ->
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.startHandshake()
            return socket.session.protocol
        }
    }

    /** 便捷重载。 */
    fun negotiate(url: URL): String = negotiate(url.host, url.port.takeIf { it != -1 } ?: url.defaultPort)

    companion object {
        /**
         * 平台信任库 + SPKI pinning（不自带锚）。[pins] 为空 = 仅平台信任库、不 pinning。
         * pin 值取被信任 CA 的 SubjectPublicKeyInfo sha256（[SpkiPins.of] / OkHttp 语法）。
         */
        fun platformPinned(
            pins: Map<String, List<String>>,
            provider: Provider? = null,
            connectTimeoutMs: Long = 10_000,
            readTimeoutMs: Long = 15_000,
        ): SecureChannel = SecureChannel(null, pins, provider, connectTimeoutMs, readTimeoutMs)
    }
}

/** [SecureChannel.getText] 的结果。 */
data class HttpBody(val text: String, val cacheControl: String?)
