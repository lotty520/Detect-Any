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
 * Exercise the local protocol client with controlled peers. See site/accuracy.md for device
 * validation.
 */
class InstrumentProbeDbusTest {

    private val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")

    /**
     * Keep silent peers connected until the caller closes so tests measure waiting costs.
     */
    private class FakeServer(private val respond: (String) -> ByteArray?) : AutoCloseable {
        /** A null reply simulates silence. */
        constructor(reply: ByteArray?) : this({ reply })

        private val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort

        /** Record requests separately for each connection. */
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
     * Simulate a server that waits for complete headers before replying.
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

    /** Inject empty process observations and only the test ports. */
    private fun collector(ports: List<Int>, budgetMs: Int = 2_000) = InstrumentProbeCollector(
        mapsLines = { listOf("1000-2000 r--p 0 00:00 0") },
        threadComms = { listOf("main") },
        dbusPorts = { ports },
        dbusBudgetMs = budgetMs,
    )

    private fun collector(port: Int, timeoutMs: Int = 2_000) = collector(listOf(port), timeoutMs)

    private fun dbusFindings(result: CollectorResult) = result.findings.filter { it.ruleId.startsWith("frida.dbus") }

    /** Reserve distinct ports together before releasing them. */
    private fun closedPorts(count: Int): List<Int> {
        val sockets = List(count) { ServerSocket(0) }
        val ports = sockets.map { it.localPort }
        sockets.forEach { it.close() }
        return ports
    }

    @Test
    fun dbusStyleAuthReplyIsReportedOnceAsConfidenceB() {
        // Retain coverage for direct authentication.
        FakeServer("REJECTED EXTERNAL DBUS_COOKIE_SHA1\r\n".toByteArray()).use { fake ->
            val round = collector(fake.port).observeOnce()
            val result = round.collect(input)
            assertEquals(InstrumentObservation.Transport.DIRECT, round.observation?.transport)
            assertEquals("frida.dbus.port${fake.port}", round.observation?.localEndpointRule())
            assertEquals(CollectorResult.Status.OK, result.status)
            val hit = dbusFindings(result).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
            assertEquals(Confidence.B, hit.confidence)
            assertEquals("frida", hit.framework)
            assertEquals("dbus-auth", hit.raw["transport"])
            assertEquals("1", result.meta["dbusHits"])
            // A line-oriented peer replies immediately.
            assertEquals("\u0000AUTH\r\n", fake.requests.single())
        }
    }

    @Test
    fun modernFridaControlEndpointIsReportedOnceAsConfidenceB() {
        // Exercise the two-stage response.
        FakeSoupEndpoint().use { fake ->
            val round = collector(fake.port, 150).observeOnce()
            val result = round.collect(input)
            assertEquals(InstrumentObservation.Transport.UPGRADED, round.observation?.transport)
            assertEquals(CollectorResult.Status.OK, result.status)
            val hit = dbusFindings(result).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
            assertEquals(Confidence.B, hit.confidence)
            assertEquals("frida", hit.framework)
            assertEquals("websocket", hit.raw["transport"])
            assertEquals("1", result.meta["dbusHits"])
            // Check both connections and their request bytes.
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
        // A generic HTTP error must not match.
        FakeServer("HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n".toByteArray()).use { http ->
            assertTrue(dbusFindings(collector(http.port).collect(input)).isEmpty())
        }
        // A header-oriented server without upgrade support must not match.
        FakeSoupEndpoint(ws = false).use { noWs ->
            assertTrue(dbusFindings(collector(noWs.port, 150).collect(input)).isEmpty())
        }
        // Reject an unrelated upgrade response.
        FakeSoupEndpoint(accept = "AAAAAAAAAAAAAAAAAAAAAA==").use { bogus ->
            assertTrue(dbusFindings(collector(bogus.port, 150).collect(input)).isEmpty())
        }
    }

    @Test
    fun ordinaryLoopbackServicesAreNotReported() {
        // Negative controls include ordinary services and closed ports.
        FakeServer("HTTP/1.1 400 Bad Request\r\nX-Auth: ANONYMOUS EXTERNAL\r\n\r\n".toByteArray()).use { http ->
            assertTrue(dbusFindings(collector(http.port).collect(input)).isEmpty())
        }
        FakeServer(null).use { silent ->
            val result = collector(silent.port, timeoutMs = 300).collect(input)
            assertEquals(CollectorResult.Status.DEGRADED, result.status)
            assertTrue(dbusFindings(result).isEmpty())
        }
        val closed = ServerSocket(0).use { it.localPort } // Release the reserved port before probing.
        val result = collector(closed, timeoutMs = 300).collect(input)
        assertEquals(CollectorResult.Status.OK, result.status)
        assertTrue(dbusFindings(result).isEmpty())
    }

    @Test
    fun dbusServerOnALaterCandidateIsFoundAfterTheClosedOnes() {
        // Closed ports must not mask a later result.
        val closed = closedPorts(2)
        FakeServer("REJECTED ANONYMOUS\r\n".toByteArray()).use { fake ->
            // Bind the test peer first.
            val hit = dbusFindings(collector(closed + fake.port, budgetMs = 2_000).collect(input)).single()
            assertEquals("frida.dbus.port${fake.port}", hit.ruleId)
        }
    }

    @Test
    fun silentListenerCostsAboutTheBudgetOnTheOnlyCandidate() {
        // One silent candidate may consume the full wait budget.
        FakeServer(null).use { silent ->
            val started = System.nanoTime()
            assertTrue(dbusFindings(collector(listOf(silent.port), budgetMs = 300).collect(input)).isEmpty())
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(elapsedMs >= 250, "gave up after ${elapsedMs}ms, before the budget")
            assertTrue(elapsedMs < 1_500, "took ${elapsedMs}ms, far past two budgets")
            // Only the initial connection should wait for a silent service.
            assertEquals(1, silent.requests.size)
        }
    }

    @Test
    fun silentListenerAmongManyCandidatesDoesNotMultiplyTheWait() {
        // Divide the total budget across candidates.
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
