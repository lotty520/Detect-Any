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
 * C9 frida 控制端点探测（2026-12-15 审计返修，2026-12-16 按真实 frida-server 的传输改判据）。app 补上
 * INTERNET 之前 Socket() 构造即 EACCES，这段探测在设备上从未真正执行过；2026-12-16 之前只用假服务
 * 验证过「回 REJECTED」这一种形态，对真实 frida-server 全漏。这里在本机回环上起假服务端，固定握手
 * 脚本、确认步骤与应答判定。设备侧真阳性 / 误报验证另见 docs/DETECTION_ACCURACY.md。
 */
class InstrumentProbeDbusTest {

    private val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    /**
     * 回环上的假服务端：每条连接读一次请求，交给 [respond] 决定应答字节。循环接连接直到关闭——
     * 判据是两段的，对同一个端口会连两次（握手，然后 /ws 确认）。返回 null 表示静默：不出声，
     * 一直挂到客户端关闭为止（客户端要等满读超时才会关）。读一次就返回的话，握手字节一到连接就关了，
     * 那测的是「读完即关」而不是静默监听，等待成本量不出来（2026-12-15 更正）。
     */
    private class FakeServer(private val respond: (String) -> ByteArray?) : AutoCloseable {
        /** 固定应答，不看请求；null = 静默。 */
        constructor(reply: ByteArray?) : this({ reply })

        private val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort

        /** 每条连接收到的原始请求，用来固定探针发了什么。 */
        val requests: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())

        init {
            Thread({
                runCatching {
                    while (true) {
                        server.accept().use { client ->
                            client.soTimeout = 5_000
                            val input = client.getInputStream()
                            val request = ByteArray(256)
                            val n = runCatching { input.read(request) }.getOrDefault(0)
                            val text = String(request, 0, n.coerceAtLeast(0), Charsets.ISO_8859_1)
                            requests += text
                            val reply = respond(text)
                            if (reply == null) {
                                val sink = ByteArray(64)
                                while (input.read(sink) != -1) Unit
                            } else {
                                client.getOutputStream().apply { write(reply); flush() }
                            }
                        }
                    }
                }
            }, "fake-dbus").apply { isDaemon = true }.start()
        }

        override fun close() = server.close()
    }

    /**
     * 像 libsoup 那样的假控制端点（应答字节取自 P8 上真实 frida-server 17.26.2，2026-12-16）：请求头没读完
     * （没见到空行）不应答；读完后按首字节决定——NUL 起（D-Bus 握手）回 400，`GET /ws` 回 101（[ws] 为 false 时
     * 一律 404），其余 404。[requests] 记下每条连接收到的原始请求。
     * 真实端点对裸握手不一定应答（经 adb 转发直连时 20 秒无应答，设备上的 nc 却能立刻拿到 400，触发条件没完全
     * 弄清），探针必须两种情况都成立，这里按较严的那种建模。此前的假服务一读到握手就回 400，把这一步掩盖了——
     * 探针在真机上看得到端口、拿不到应答，主机测试却全绿。
     */
    private class FakeSoupEndpoint(
        private val ws: Boolean = true,
        private val accept: String = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    ) : AutoCloseable {
        private val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort
        val requests: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())

        init {
            Thread({
                runCatching {
                    while (true) {
                        server.accept().use { client ->
                            client.soTimeout = 5_000
                            val input = client.getInputStream()
                            val request = java.io.ByteArrayOutputStream()
                            val buf = ByteArray(256)
                            var text = ""
                            while (request.size() < 1024) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                request.write(buf, 0, n)
                                text = request.toString("ISO-8859-1")
                                if (text.contains("\r\n\r\n")) break
                            }
                            requests += text
                            val reply = when {
                                text.startsWith("\u0000") -> "HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
                                ws && text.startsWith("GET /ws ") ->
                                    "HTTP/1.1 101 Switching Protocols\r\nDate: Wed, 16 Dec 2026 07:26:10 GMT\r\n" +
                                        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n"
                                else -> "HTTP/1.0 404 Not Found\r\nDate: Wed, 16 Dec 2026 07:26:10 GMT\r\nContent-Length: 0\r\n\r\n"
                            }
                            client.getOutputStream().apply { write(reply.toByteArray(Charsets.ISO_8859_1)); flush() }
                        }
                    }
                }
            }, "fake-soup").apply { isDaemon = true }.start()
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
        // 旧式判据：裸 TCP 上的 D-Bus 认证服务端对不带机制的 AUTH 的应答形态（REJECTED + 机制列表）。
        // 真实 frida-server 上没见过这一档（见 C9Analyzer.isDBusAuthServerReply），判据保留给更早的版本
        FakeServer("REJECTED EXTERNAL DBUS_COOKIE_SHA1\r\n".toByteArray()).use { fake ->
            val result = collector(fake.port).collect(input)
            assertEquals(CollectorResult.Status.OK, result.status)
            val hit = dbusFindings(result).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
            assertEquals(Confidence.B, hit.confidence)
            assertEquals("frida", hit.framework)
            assertEquals("dbus-auth", hit.raw["transport"])
            assertEquals("1", result.meta["dbusHits"])
            // 按行应答的服务端立刻回话：探针不该再往这条连接里补空行
            assertEquals("\u0000AUTH\r\n", fake.requests.single())
        }
    }

    @Test
    fun modernFridaControlEndpointIsReportedOnceAsConfidenceB() {
        // 真实 frida-server 16.5.7–17.26.2 的形态（libsoup）：裸握手不应答，读到空行才回 400，再由 /ws 升级确认
        FakeSoupEndpoint().use { fake ->
            val result = collector(fake.port, 150).collect(input)
            assertEquals(CollectorResult.Status.OK, result.status)
            val hit = dbusFindings(result).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
            assertEquals(Confidence.B, hit.confidence)
            assertEquals("frida", hit.framework)
            assertEquals("websocket", hit.raw["transport"])
            assertEquals("1", result.meta["dbusHits"])
            // 探针发给端点的两条连接：握手 + 等不到应答后补上的空行；然后是带固定 Key 的 /ws 升级
            val handshake = fake.requests[0]
            assertTrue(handshake.startsWith("\u0000AUTH\r\n"), handshake)
            assertTrue(handshake.endsWith("\r\n\r\n"), handshake)
            val upgrade = fake.requests[1]
            assertTrue(upgrade.startsWith("GET /ws HTTP/1.1\r\n"), upgrade)
            assertTrue(upgrade.contains("\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"), upgrade)
        }
    }

    @Test
    fun http400AloneIsNotReported() {
        // 只回 400 不够：回环上的普通 HTTP 服务对什么都回 400，没有 /ws 升级 → 不产出
        FakeServer("HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n".toByteArray()).use { http ->
            assertTrue(dbusFindings(collector(http.port).collect(input)).isEmpty())
        }
        // 像 libsoup 一样读完请求头才回 400，但没有 /ws → 不产出
        FakeSoupEndpoint(ws = false).use { noWs ->
            assertTrue(dbusFindings(collector(noWs.port, 150).collect(input)).isEmpty())
        }
        // 端点有 /ws，但 Accept 不是对我们 Key 的应答 → 不是按 RFC 算的 WebSocket 服务端 → 不产出
        FakeSoupEndpoint(accept = "AAAAAAAAAAAAAAAAAAAAAA==").use { bogus ->
            assertTrue(dbusFindings(collector(bogus.port, 150).collect(input)).isEmpty())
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
        // 现代设备的形态：候选只有默认端口。端口开着却不应答时才等——第一次读等满预算，补发空行后再读又等满，
        // 所以静默成本至多两份预算（补空行是为了让 libsoup 结束解析，见 collector）；关着的端口仍是零。
        FakeServer(null).use { silent ->
            val started = System.nanoTime()
            assertTrue(dbusFindings(collector(listOf(silent.port), budgetMs = 300).collect(input)).isEmpty())
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(elapsedMs >= 250, "gave up after ${elapsedMs}ms, before the budget")
            assertTrue(elapsedMs < 1_500, "took ${elapsedMs}ms, far past two budgets")
            // 静默监听只拒绝了握手这一条连接上的两段字节
            assertEquals(1, silent.requests.size)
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
