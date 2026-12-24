package com.detectany.collectors.instrumentprobe

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Host fixtures for process observation analysis.
 */
class C9AnalyzerTest {

    // Observed cluster of anonymous executable regions.
    private val gadgetRwxMaps = listOf(
        "7856800000-7856807000 rwxp 00000000 00:00 0 ",
        "786c000000-786c007000 rwxp 00000000 00:00 0 ",
        "7893601000-7893608000 rwxp 00000000 00:00 0 ",
        "7893851000-7893852000 rwxp 00000000 00:00 0 ",
        "789385a000-789385b000 rwxp 00000000 00:00 0 ",
    )

    // Clean process with file-backed code.
    private val cleanMaps = listOf(
        "7046d5b000-7046d5f000 r--p 00000000 fd:00 1234 /data/app/~~xyz/com.detectany.app-Abc/lib/arm64/libdetectany_native.so",
        "7046d60000-7046d64000 r-xp 00004000 fd:00 1234 /data/app/~~xyz/com.detectany.app-Abc/lib/arm64/libdetectany_native.so",
        "7fc8e2a000-7fc8e6b000 rw-p 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
        "7f8a000000-7f8a002000 rw-p 00000000 00:00 0 ",
    )

    @Test
    fun anonRwxCoverage_detectsGadgetClusters() {
        val cov = C9Analyzer.anonRwxCoverage(gadgetRwxMaps)
        assertEquals(5, cov.regions)
        assertEquals(0x7000L * 3 + 0x1000L * 2, cov.bytes) // 3×28KB + 2×4KB = 92KB
        assertTrue(cov.hit, "Expected a match for the observed gadget cluster (5 regions, 92 KB)")
    }

    @Test
    fun anonRwxCoverage_cleanProcessZero() {
        val cov = C9Analyzer.anonRwxCoverage(cleanMaps)
        assertEquals(0, cov.regions)
        assertFalse(cov.hit, "Named JIT caches and file-backed mappings must pass the clean control")
    }

    @Test
    fun anonRwxCoverage_excludesNamedAndPathedRwx() {
        // Ignore named and file-backed executable regions.
        val maps = listOf(
            "7f00000000-7f00001000 rwxp 00000000 00:00 0 [anon:dalvik-jit-code-cache]",
            "7f10000000-7f10001000 rwxp 00000000 fd:00 9 /data/app/x/lib/arm64/libexample.so",
        )
        assertFalse(C9Analyzer.anonRwxCoverage(maps).hit)
    }

    @Test
    fun anonRwxCoverage_thresholdBoundaries() {
        // One small region falls below both thresholds.
        assertFalse(C9Analyzer.anonRwxCoverage(listOf("1000-2000 rwxp 00000000 00:00 0 ")).hit)
        // Two small regions meet the count threshold.
        assertTrue(C9Analyzer.anonRwxCoverage(listOf("1000-2000 rwxp 00000000 00:00 0 ", "3000-4000 rwxp 00000000 00:00 0 ")).hit)
        // One large region meets the byte threshold.
        assertTrue(C9Analyzer.anonRwxCoverage(listOf("1000-5000 rwxp 00000000 00:00 0 ")).hit)
    }

    // Executable external mappings.

    @Test
    fun externalExecMapping_detectsGadgetInDataLocalTmp() {
        val maps = cleanMaps + "7a40000000-7a40010000 r-xp 00000000 fd:00 55 /data/local/tmp/fg.so"
        assertEquals("/data/local/tmp/fg.so", C9Analyzer.externalExecMapping(maps))
    }

    @Test
    fun externalExecMapping_sdcardAndStoragePrefixes() {
        assertEquals(
            "/sdcard/Download/evil.so",
            C9Analyzer.externalExecMapping(listOf("7000-8000 r-xp 00000000 00:00 0 /sdcard/Download/evil.so")),
        )
        assertEquals(
            "/storage/emulated/0/x.so",
            C9Analyzer.externalExecMapping(listOf("7000-8000 --xp 00000000 00:00 0 /storage/emulated/0/x.so")),
        )
    }

    @Test
    fun externalExecMapping_ignoresNonExecAndInternalPaths() {
        // Ignore data and ordinary application code.
        assertNull(C9Analyzer.externalExecMapping(listOf("7000-8000 rw-p 00000000 00:00 0 /sdcard/data.bin")))
        assertNull(C9Analyzer.externalExecMapping(cleanMaps))
        // Private application paths are outside this classifier.
        assertNull(
            C9Analyzer.externalExecMapping(listOf("7000-8000 r-xp 00000000 00:00 0 /data/data/com.detectany.app/code_cache/fg.so")),
        )
    }

    // Correlated GLib threads.

    @Test
    fun glibPair_presentInRenamedGadgetProcess() {
        // Observed gmain and gdbus pair.
        val threads = listOf("DetectAny-Colle", "xum-js-loop", "xrida-gadget", "gmain", "gdbus", "binder:1_2", "RenderThread")
        assertTrue(C9Analyzer.hasGlibPair(threads))
    }

    @Test
    fun glibPair_absentOnCleanApp() {
        // Clean browser and app controls.
        assertFalse(C9Analyzer.hasGlibPair(listOf("main", "RenderThread", "binder:1_2", "hwuiTask0")))
        // A single GLib thread is inconclusive.
        assertFalse(C9Analyzer.hasGlibPair(listOf("main", "gmain", "RenderThread")))
    }

    // Socket table candidates.

    /** Build a TCP table row. */
    private fun tcpLine(port: Int, state: String = "0A") =
        "   0: 0100007F:%04X 00000000:0000 $state 00000000:00000000 00:00000000 00000000 1000 0 12345".format(port)

    @Test
    fun dbusCandidates_defaultPortFirst_thenEphemeralListenersOnly() {
        val lines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            tcpLine(5555),                 // Keep listeners.
            tcpLine(8080, state = "01"),  // Ignore established connections.
            tcpLine(25),                   // Ignore privileged ports.
            tcpLine(C9Analyzer.FRIDA_DEFAULT_PORT), // Deduplicate the default port.
        )
        assertEquals(listOf(C9Analyzer.FRIDA_DEFAULT_PORT, 5555), C9Analyzer.dbusCandidatePorts(lines))
    }

    @Test
    fun dbusCandidates_defaultPortSurvivesTheCap() {
        // Keep the default candidate when the list is full.
        val lines = List(C9Analyzer.MAX_DBUS_PROBE_PORTS + 5) { tcpLine(20_000 + it) }
        val candidates = C9Analyzer.dbusCandidatePorts(lines)
        assertEquals(true, C9Analyzer.candidatePorts(lines).second)
        assertEquals(false, C9Analyzer.candidatePorts(lines.take(2)).second)
        assertEquals(C9Analyzer.MAX_DBUS_PROBE_PORTS, candidates.size)
        assertEquals(C9Analyzer.FRIDA_DEFAULT_PORT, candidates.first())
    }

    @Test
    fun dbusCandidates_unreadableProcNetFallsBackToTheDefaultPort() {
        // Restricted socket tables leave only the default candidate.
        assertEquals(listOf(27042), C9Analyzer.dbusCandidatePorts(emptyList()))
        assertEquals(listOf(27042), C9Analyzer.dbusCandidatePorts(listOf("  sl  local_address rem_address   st")))
        // Malformed rows must be safe.
        assertEquals(listOf(27042), C9Analyzer.dbusCandidatePorts(listOf("header", "garbage", "", "a:b:c")))
    }

    // Wait budget per candidate.

    @Test
    fun dbusTimeout_budgetIsSplitAcrossCandidatesWithAFloor() {
        val budget = C9Analyzer.DBUS_PROBE_BUDGET_MS
        assertEquals(budget, C9Analyzer.dbusPortTimeoutMs(budget, 1)) // One candidate receives the entire budget.
        assertEquals(budget / 2, C9Analyzer.dbusPortTimeoutMs(budget, 2))
        assertEquals(budget, C9Analyzer.dbusPortTimeoutMs(budget, 0))
        // Respect the floor when dividing a small budget.
        assertEquals(budget / C9Analyzer.MAX_DBUS_PROBE_PORTS, C9Analyzer.dbusPortTimeoutMs(budget, C9Analyzer.MAX_DBUS_PROBE_PORTS))
        assertEquals(C9Analyzer.DBUS_MIN_PORT_TIMEOUT_MS, C9Analyzer.dbusPortTimeoutMs(12, 40))
    }

    @Test
    fun dbusTimeout_totalWaitNeverExceedsTheUnsplitWorstCase() {
        // Check the total wait across all candidates.
        for (candidates in 1..C9Analyzer.MAX_DBUS_PROBE_PORTS) {
            val perPort = C9Analyzer.dbusPortTimeoutMs(C9Analyzer.DBUS_PROBE_BUDGET_MS, candidates)
            val unsplit = C9Analyzer.DBUS_MIN_PORT_TIMEOUT_MS * candidates
            assertTrue(perPort * candidates <= maxOf(C9Analyzer.DBUS_PROBE_BUDGET_MS, unsplit), "candidates=$candidates perPort=$perPort")
        }
    }

    // Authentication reply parsing.

    @Test
    fun dbusReply_wholeRejectedLineListingAMechanism() {
        // Known authentication reply.
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL DBUS_COOKIE_SHA1\r\n"))
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL ANONYMOUS\r\n"))
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL DBUS_COOKIE_SHA1 ANONYMOUS\r\n"))
        // Only inspect the first complete line.
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED EXTERNAL\r\nOK deadbeefdeadbeefdeadbeefdeadbeef\r\n"))
        // Require a standard mechanism even when extensions appear.
        assertTrue(C9Analyzer.isDBusAuthServerReply("REJECTED ANONYMOUS CUSTOM_X1\r\n"))
    }

    @Test
    fun dbusReply_anythingElseIsNotAFridaEndpoint() {
        for (reply in listOf(
            "REJECTED\r\n",                          // Missing mechanism list.
            "REJECTED FOO BAR\r\n",                  // Unknown mechanisms only.
            "rejected external\r\n",                 // Respect case.
            "ERROR \"Unknown command\"\r\n",         // Malformed input response.
            "OK deadbeef\r\n",
            "HTTP/1.1 400 Bad Request\r\nX-Auth: ANONYMOUS EXTERNAL\r\n", // A substring alone is insufficient.
            "AUTH ANONYMOUS\r\n",
            "xx REJECTED EXTERNAL\r\n",              // Reject a misplaced token.
            "REJECTED EXTERNAL\n",                   // Require a complete CRLF line.
            "REJECTED EXTERNAL DBUS-COOKIE\r\n",     // Invalid mechanism character.
            "",
        )) {
            assertFalse(C9Analyzer.isDBusAuthServerReply(reply), reply)
        }
    }

    // HTTP upgrade validation.

    /** Recorded initial response. */
    private val realHttp400 = "HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"

    /** Recorded upgrade response. */
    private val real101 = "HTTP/1.1 101 Switching Protocols\r\nDate: Wed, 16 Dec 2026 07:26:10 GMT\r\n" +
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"

    @Test
    fun dbusHandshake_realFridaServerAnswersHttp400NotRejected() {
        // The initial error alone cannot identify the protocol.
        assertTrue(C9Analyzer.isHttpErrorReply(realHttp400))
        assertFalse(C9Analyzer.isDBusAuthServerReply(realHttp400))
        assertTrue(C9Analyzer.isHttpErrorReply("HTTP/1.1 400 Bad Request\r\n\r\n"))
        // Unrelated replies cannot initiate confirmation.
        for (reply in listOf(
            "HTTP/1.0 404 Not Found\r\nDate: Wed, 16 Dec 2026 07:26:10 GMT\r\nContent-Length: 0\r\n\r\n",
            real101,
            "HTTP/1.0 200 OK\r\n\r\n",
            "REJECTED EXTERNAL\r\n",
            "",
        )) {
            assertFalse(C9Analyzer.isHttpErrorReply(reply), reply)
        }
    }

    @Test
    fun websocketUpgradeReply_needs101UpgradeAndTheRfcAcceptForOurKey() {
        assertTrue(C9Analyzer.isWebSocketUpgradeReply(real101))
        // Header order and name case are immaterial.
        assertTrue(
            C9Analyzer.isWebSocketUpgradeReply(
                "HTTP/1.1 101\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nUPGRADE: WebSocket\r\n\r\n",
            ),
        )
        // Stop at the header boundary.
        assertTrue(C9Analyzer.isWebSocketUpgradeReply(real101 + "\u0081\u0005hello"))
        for (reply in listOf(
            real101.replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "AAAAAAAAAAAAAAAAAAAAAA=="), // Wrong acceptance value.
            real101.replace("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", ""), // Missing acceptance header.
            real101.replace("Upgrade: websocket\r\n", ""), // Missing upgrade.
            real101.replace("101 Switching Protocols", "200 OK"), // Wrong status.
            "HTTP/1.1 101 Switching Protocols\r\n", // Incomplete headers.
            "",
        )) {
            assertFalse(C9Analyzer.isWebSocketUpgradeReply(reply), reply)
        }
    }

    @Test
    fun websocketUpgradeRequest_asksForWsWithTheRfcExampleKey() {
        val request = C9Analyzer.webSocketUpgradeRequest(27042)
        assertTrue(request.startsWith("GET /ws HTTP/1.1\r\n"))
        assertTrue(request.contains("\r\nHost: 127.0.0.1:27042\r\n"))
        assertTrue(request.contains("\r\nUpgrade: websocket\r\n"))
        assertTrue(request.contains("\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"))
        assertTrue(request.contains("\r\nSec-WebSocket-Version: 13\r\n"))
        assertTrue(request.endsWith("\r\n\r\n"))
    }

    @Test
    fun dbusHandshake_isANulByteFollowedByBareAuth() {
        val bytes = C9Analyzer.DBUS_AUTH_HANDSHAKE.toByteArray(Charsets.ISO_8859_1)
        assertEquals(byteArrayOf(0, 65, 85, 84, 72, 13, 10).toList(), bytes.toList())
    }

    @Test
    fun httpHeaderEnd_isABlankLine() {
        // A server may wait for the end of the request.
        assertEquals("\r\n", C9Analyzer.HTTP_HEADER_END)
    }
}
