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

    /**
     * 回环上的假服务端：读到握手行后回一行应答。[reply] = null 表示静默——不出声，一直挂到客户端
     * 关闭为止（客户端要等满读超时才会关）。读一次就返回的话，握手字节一到连接就关了，
     * 那测的是「读完即关」而不是静默监听，等待成本量不出来（2026-12-15 更正）。
     */
    private class FakeServer(private val reply: ByteArray?) : AutoCloseable {
        private val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort

        init {
            Thread({
                runCatching {
                    server.accept().use { client ->
                        client.soTimeout = 5_000
                        val input = client.getInputStream()
                        if (reply == null) {
                            val sink = ByteArray(64)
                            while (input.read(sink) != -1) Unit
                        } else {
                            input.read(ByteArray(64))
                            client.getOutputStream().apply { write(reply); flush() }
                        }
                    }
                }
            }, "fake-dbus").apply { isDaemon = true }.start()
        }

        override fun close() = server.close()
    }

    /** maps / 线程读取注入空表，其余防线不参与；候选端口即注入的那几个。 */
    private fun collector(ports: List<Int>, budgetMs: Int = 2_000) = InstrumentProbeCollector(
        mapsLines = { emptyList() },
        threadComms = { emptyList() },
        dbusPorts = { ports },
        dbusBudgetMs = budgetMs,
    )

    private fun collector(port: Int, timeoutMs: Int = 2_000) = collector(listOf(port), timeoutMs)

    private fun dbusFindings(result: CollectorResult) = result.findings.filter { it.ruleId.startsWith("frida.dbus") }

    /** 同时占住一批端口、记下端口号后全部释放：此刻都无监听。 */
    private fun closedPorts(count: Int): List<Int> {
        val sockets = List(count) { ServerSocket(0) }
        val ports = sockets.map { it.localPort }
        sockets.forEach { it.close() }
        return ports
    }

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

    @Test
    fun dbusServerOnALaterCandidateIsFoundAfterTheClosedOnes() {
        // 候选不止默认端口时（root / 旧版本的端口枚举）：前面几个关着不影响后面的命中
        val closed = closedPorts(2)
        FakeServer("REJECTED ANONYMOUS\r\n".toByteArray()).use { fake ->
            // 假服务先于 closedPorts 绑定：刚释放的端口不会再被它占走
            val hit = dbusFindings(collector(closed + fake.port, budgetMs = 2_000).collect(input)).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
        }
    }

    @Test
    fun silentListenerCostsAboutTheBudgetOnTheOnlyCandidate() {
        // 现代设备的形态：候选只有默认端口。端口开着却不应答时才等满预算——读超时不会早于预算，
        // 也不会拖成别的量级（静默成本 = 预算，正是把预算做成平摊规则的原因）
        FakeServer(null).use { silent ->
            val started = System.nanoTime()
            assertTrue(dbusFindings(collector(listOf(silent.port), budgetMs = 300).collect(input)).isEmpty())
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(elapsedMs >= 250, "gave up after ${elapsedMs}ms, before the budget")
            assertTrue(elapsedMs < 1_500, "took ${elapsedMs}ms, far past the budget")
        }
    }

    @Test
    fun silentListenerAmongManyCandidatesDoesNotMultiplyTheWait() {
        // 等待预算平摊到各候选端口：静默监听只拖慢它那一份（下限 5ms），不是整份预算，也不是「每端口一份」
        FakeServer(null).use { silent ->
            val ports = closedPorts(19) + listOf(silent.port) + closedPorts(1)
            val started = System.nanoTime()
            val result = collector(ports, budgetMs = 200).collect(input)
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(dbusFindings(result).isEmpty())
            assertTrue(elapsedMs < 150, "21 candidates took ${elapsedMs}ms")
        }
    }
}
