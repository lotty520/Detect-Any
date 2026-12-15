package com.detectany.feature.attestation

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * HttpCrlFetcher 纯解析面测试。
 * 注：HTTP 回环（body/状态码/上限）不在本模块测——Android library 的 unit test 编译
 * 对 android.jar 的 com.sun.net.httpserver 桩（方法缺失）；2026-12-14 起 HttpCrlFetcher 经
 * SecureChannel.getText 取数，该路径的回环由 compat/platform 的 SecureChannelTest
 * （getText* 用例）覆盖；pin 常量由 GooglePinsTest 以真实证书核对。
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
        assertTrue(HttpCrlFetcher.parseMaxAge("max-age=abc") == null, "垃圾值忽略而非崩溃")
    }

    @Test
    fun endpointsOutsideThePinnedHostAreRefusedBeforeAnyNetwork() {
        // pin 只覆盖 android.googleapis.com：换主机/降级 http/仿冒子域都不得静默失去锁定。
        // 校验先于一切 I/O——本用例不联网（channel 是 lazy 的，此处不会初始化）。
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
