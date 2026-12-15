package com.detectany.feature.attestation

import com.detectany.compat.platform.net.GooglePins
import com.detectany.compat.platform.net.SecureChannel
import java.net.URL

/**
 * P2-3 在线通道（2026-11-16 落地）：CRL 真实拉取器。
 * 失败抛异常由 CrlStore 降级（快照兜底 / 标记吊销检查未执行），绝不阻断扫描。
 * max-age 解析 Cache-Control（含 s-maxage 优先）。
 *
 * 2026-12-14 审计修复（三处叠加，此前该通道在 app 内从未成功过）：
 * 1. 传输由 HttpURLConnection 换成 [SecureChannel]：平台信任库 + GTS 根 SPKI pinning——
 *    系统信任库被植入第三方 CA（root/Magisk 系统证书模块）时握手失败，而不是拿着可能被
 *    删掉吊销条目的「列表」当真；
 * 2. 有界读取不再用 API 33 的 readNBytes（低版本 NoSuchMethodError 被吞 → 静默失效）；
 * 3. INTERNET 权限在 app Manifest 补声明（原先每次 EACCES）。
 */
object HttpCrlFetcher {

    private const val CONNECT_TIMEOUT_MS = 5_000L
    private const val READ_TIMEOUT_MS = 10_000L
    private const val MAX_BODY_BYTES = 1 shl 20 // 1MB 上限（CRL status JSON 实测 ~190KB）

    private val channel: SecureChannel by lazy {
        SecureChannel.platformPinned(
            pins = GooglePins.forAndroidGoogleApis(),
            connectTimeoutMs = CONNECT_TIMEOUT_MS,
            readTimeoutMs = READ_TIMEOUT_MS,
        )
    }

    /** 返回 (body, cacheControlMaxAgeSeconds?)；非 2xx / 超时 / 超限 / pin 不符 → 异常（调用方降级）。 */
    fun fetch(url: String): Pair<String, Long?> {
        // 证书锁定只覆盖 Google 自有主机（[GooglePins]）：换主机会让 CertificatePinner 无 pin 可比、
        // 静默退回「仅系统信任」——与「仅接受 Google 自有根」的契约相悖。按不可达处理，由调用方降级。
        val endpoint = URL(url)
        require(endpoint.protocol == "https" && endpoint.host == GooglePins.HOST_ANDROID_GOOGLEAPIS) {
            "refusing CRL endpoint outside the pinned host: $endpoint"
        }
        val body = channel.getText(endpoint, accept = "application/json", maxBodyBytes = MAX_BODY_BYTES)
        return body.text to parseMaxAge(body.cacheControl)
    }

    /** "max-age=3600" / "public, s-maxage=86400, max-age=600" → 86400（s-maxage 优先）。 */
    internal fun parseMaxAge(header: String?): Long? {
        if (header.isNullOrBlank()) return null
        val directives = header.split(',').map { it.trim().lowercase() }
        val pick = { key: String ->
            directives.firstOrNull { it.startsWith("$key=") }?.substringAfter('=')?.toLongOrNull()
        }
        return pick("s-maxage") ?: pick("max-age")
    }
}
