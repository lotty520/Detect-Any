package com.detectany.compat.platform.net

import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * SPKI pin 工具：计算/承载证书公钥的 sha256/BASE64 pin（OkHttp CertificatePinner 语法）。
 */
@OptIn(ExperimentalEncodingApi::class)
object SpkiPins {

    /** 计算证书 SubjectPublicKeyInfo 的 sha256/xxx pin。 */
    fun of(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        // Base64 用 Kotlin 标准库：JDK 自带的 Base64 工具类需 API 26，而纯 JVM 模块不过 Android lint
        // （encode() 不限制字节内容——摘要里可能含换行字节，encodeToString 会因此抛出）
        return "sha256/" + Base64.Default.encode(digest)
    }

    /** 由锚证书集合构造仅信任这些锚的 KeyStore（忽略系统信任库）。 */
    fun anchorKeyStore(anchors: List<X509Certificate>): KeyStore {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null)
        anchors.forEachIndexed { index, cert ->
            ks.setCertificateEntry("detectany-anchor-$index", cert)
        }
        return ks
    }
}
