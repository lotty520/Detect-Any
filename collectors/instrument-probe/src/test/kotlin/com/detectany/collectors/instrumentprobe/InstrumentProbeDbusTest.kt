package com.detectany.collectors.instrumentprobe

import com.detectany.core.model.Confidence
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * C9 D-Bus 握手探测（2026-12-15 审计返修）。app 补上 INTERNET 之前 Socket() 构造即 EACCES，
 * 这段探测在设备上从未真正执行过——这里在本机回环上起假服务端，固定握手脚本与应答判定。
 * 设备侧真阳性 / 误报验证另见 docs/DETECTION_ACCURACY.md。
 */
class InstrumentProbeDbusTest {

    private val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    /** 回环上的假服务端：读到握手行后回一行应答（[reply] = null 表示不应答、挂到客户端超时）。 */
    private class FakeServer(private val reply: ByteArray?) : AutoCloseable {
        private val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort

        init {
            Thread({
                runCatching {
                    server.accept().use { client ->
                        client.soTimeout = 5_000
                        client.getInputStream().read(ByteArray(64))
                        reply?.let { client.getOutputStream().apply { write(it); flush() } }
                    }
                }
            }, "fake-dbus").apply { isDaemon = true }.start()
        }

        override fun close() = server.close()
    }

    /** 候选端口只有注入的那个；maps / 线程读取注入空表，其余防线不参与。 */
    private fun collector(port: Int, timeoutMs: Int = 2_000) = InstrumentProbeCollector(
        mapsLines = { emptyList() },
        threadComms = { emptyList() },
        dbusPorts = { listOf(port) },
        dbusTimeoutMs = timeoutMs,
    )

    private fun dbusFindings(result: CollectorResult) = result.findings.filter { it.ruleId.startsWith("frida.dbus") }

    @Test
    fun dbusStyleAuthReplyIsReportedOnceAsConfidenceB() {
        // D-Bus 认证服务端对不带机制的 AUTH 的应答形态（GLib GDBusServer：REJECTED + 机制列表）
        FakeServer("REJECTED EXTERNAL DBUS_COOKIE_SHA1\r\n".toByteArray()).use { fake ->
            val result = collector(fake.port).collect(input)
            assertEquals(CollectorResult.Status.OK, result.status)
            val hit = dbusFindings(result).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
            assertEquals(Confidence.B, hit.confidence)
            assertEquals("frida", hit.framework)
            assertEquals("1", result.meta["dbusHits"])
        }
    }

    @Test
    fun ordinaryLoopbackServicesAreNotReported() {
        // 回环上的普通服务（HTTP 400 应答，哪怕正文里带 EXTERNAL / ANONYMOUS 大写词——旧子串判据会误命中）、
        // 不应答的连接、无监听端口：均不得产出
        FakeServer("HTTP/1.1 400 Bad Request\r\nX-Auth: ANONYMOUS EXTERNAL\r\n\r\n".toByteArray()).use { http ->
            assertTrue(dbusFindings(collector(http.port).collect(input)).isEmpty())
        }
        FakeServer(null).use { silent ->
            assertTrue(dbusFindings(collector(silent.port, timeoutMs = 300).collect(input)).isEmpty())
        }
        val closed = ServerSocket(0).use { it.localPort } // 取一个空闲端口后立刻释放：无监听
        assertTrue(dbusFindings(collector(closed, timeoutMs = 300).collect(input)).isEmpty())
    }
}
