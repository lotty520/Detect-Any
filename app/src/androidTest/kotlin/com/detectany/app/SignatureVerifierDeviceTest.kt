package com.detectany.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.detectany.data.signature.SignatureVerifier
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * 2026-12-15 审计返修：ed25519 验签器在设备上实际构造并验签。
 *
 * 原实现走 JCA（KeyFactory / Signature "Ed25519"）：Android 平台 Conscrypt 没有这个算法，构造即抛
 * NoSuchAlgorithmException——热更新通道在设备上从未可用，而主机测试全绿（桌面 JDK 自带 SunEC）。
 * 现为 BouncyCastle 轻量 API。本用例是「设备上确实能构造」的唯一实证，主机测试替代不了。
 *
 * 数据取自 RFC 8032 §7.1 TEST 1（空消息）：不依赖任何 provider 生成密钥或签名。
 */
@RunWith(AndroidJUnit4::class)
class SignatureVerifierDeviceTest {

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun b64(bytes: ByteArray): String = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)

    @Test
    fun verifierConstructsAndVerifiesOnDevice() {
        val publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val signature = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        // X.509 SubjectPublicKeyInfo（RFC 8410）：固定前缀 + 32 字节原始公钥
        val spki = hex("302a300506032b6570032100") + publicKey
        val verifier = SignatureVerifier(b64(spki))

        assertTrue("RFC 8032 向量必须通过", verifier.verify(ByteArray(0), b64(signature)))
        assertFalse("消息改动即不通过", verifier.verify(byteArrayOf(1), b64(signature)))
    }

    @Test
    fun malformedConfiguredKeyFailsLoudlyAtConstruction() {
        try {
            SignatureVerifier("not-a-key")
            throw AssertionError("坏公钥必须构造失败——装配方据此报独立原因，而非「未配置」")
        } catch (_: IllegalArgumentException) {
        }
    }
}
