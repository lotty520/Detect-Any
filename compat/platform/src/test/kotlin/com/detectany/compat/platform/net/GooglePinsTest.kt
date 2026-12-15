package com.detectany.compat.platform.net

import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * 2026-12-14 审计修复的回归面：吊销列表端点的证书锁定。
 * 夹具 = 真实公开证书（pki.goog 的 GTS 根、android.googleapis.com 与 www.github.com 当日下发的链）。
 *
 * OkHttp 的 CertificatePinner.check 会先用平台信任库清理链、再做 pin 比对，因此这里的断言
 * 正是生产握手路径上的两步：真实 Google 链「受平台信任 + 命中 pin」；别的 CA 签发的受信链
 * 「受平台信任但不命中 pin → 拒绝」——后者正是 pinning 相对纯平台信任多出来的那道门。
 */
class GooglePinsTest {

    private fun certs(resource: String): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        javaClass.classLoader!!.getResourceAsStream(resource)!!.use {
            return cf.generateCertificates(it).filterIsInstance<X509Certificate>()
        }
    }

    private fun pinnerPins() =
        SecureChannel.platformPinned(GooglePins.forAndroidGoogleApis()).newClient().certificatePinner

    @Test
    fun pinsAreExactlyTheGtsRootsPublicKeys() {
        val roots = certs("pki/gts_roots.pem")
        assertEquals(4, roots.size)
        assertEquals(roots.map { SpkiPins.of(it) }.toSet(), GooglePins.GTS_ROOT_SPKI.toSet())
        assertEquals("android.googleapis.com", GooglePins.HOST_ANDROID_GOOGLEAPIS)
    }

    @Test
    fun liveGoogleChainIsTrustedAndSatisfiesPinning() {
        // leaf → WE2 → GTS Root R4（交叉签名）；链上无 R4 以外的 pin 命中对象
        val chain = certs("pki/googleapis_chain.pem")
        assertEquals(3, chain.size)
        pinnerPins().check(GooglePins.HOST_ANDROID_GOOGLEAPIS, chain) // 不抛 = 平台信任通过 + pin 命中
    }

    @Test
    fun trustedChainFromAnotherCaFailsPinning() {
        // 链能通过平台信任（Sectigo/USERTrust 根在系统信任库内）——若只有平台信任它会被接受；
        // pin 把它挡下：非 Google 自有根签发的链一律握手失败
        val foreign = certs("pki/foreign_chain_github.pem")
        assertEquals(3, foreign.size)
        val ex = assertFailsWith<SSLPeerUnverifiedException> {
            pinnerPins().check(GooglePins.HOST_ANDROID_GOOGLEAPIS, foreign)
        }
        val message = ex.message.orEmpty()
        assertTrue(message.contains("Certificate pinning failure!"), "必须败在 pin 比对而非链清理: $message")
        assertTrue(!message.contains("Failed to find a trusted cert"), "夹具链应受平台信任: $message")
    }

    @Test
    fun pinsOnlyApplyToThePinnedHost() {
        // 未 pin 的主机：同一 pinner 不做任何约束
        pinnerPins().check("www.github.com", certs("pki/foreign_chain_github.pem"))
    }
}
