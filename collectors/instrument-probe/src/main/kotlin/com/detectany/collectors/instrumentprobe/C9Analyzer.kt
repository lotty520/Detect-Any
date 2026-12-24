package com.detectany.collectors.instrumentprobe

/**
 * Pure analysis of process observations for host tests.
 */
object C9Analyzer {

    /** External executable locations for an untrusted app. */
    val EXTERNAL_PREFIXES = listOf("/data/local/", "/sdcard/", "/storage/")

    /** Summarize the number and size of unnamed executable regions. */
    data class RwxCoverage(val regions: Int, val bytes: Long) {
        val hit: Boolean get() = regions >= 2 || bytes >= 16 * 1024
    }

    /** Exclude named and file-backed mappings. */
    fun anonRwxCoverage(mapsLines: List<String>): RwxCoverage {
        var regions = 0
        var bytes = 0L
        for (line in mapsLines) {
            if (!line.contains("rwxp")) continue
            val path = line.trim().substringAfterLast(' ', "")
            if (path.startsWith("/") || path.startsWith("[")) continue
            regions++
            bytes += line.split(Regex("\\s+"))[0].split("-").let {
                (it.getOrNull(1)?.toLongOrNull(16) ?: 0L) - (it.getOrNull(0)?.toLongOrNull(16) ?: 0L)
            }
        }
        return RwxCoverage(regions, bytes)
    }

    /** Report matching executable paths. */
    fun externalExecMapping(mapsLines: List<String>, prefixes: List<String> = EXTERNAL_PREFIXES): String? =
        externalExecPaths(mapsLines, prefixes).firstOrNull()

    internal fun externalExecPaths(mapsLines: List<String>, prefixes: List<String> = EXTERNAL_PREFIXES) = sequence {
        for (line in mapsLines) {
            val perms = line.split(Regex("\\s+")).getOrNull(1) ?: continue
            if (!perms.contains('x')) continue
            val path = line.trim().substringAfterLast(' ', "")
            if (prefixes.any { path.startsWith(it) }) yield(path)
        }
    }

    /** Look for correlated GLib thread names. */
    fun hasGlibPair(threadComms: List<String>): Boolean =
        threadComms.any { it == "gmain" } && threadComms.any { it == "gdbus" }

    /** Default local port. */
    const val FRIDA_DEFAULT_PORT = 27042

    /** Bound the number of candidates sharing the timeout. */
    const val MAX_DBUS_PROBE_PORTS = 20

    /**
     * Total waiting budget in milliseconds.
     */
    const val DBUS_PROBE_BUDGET_MS = 300

    /** Minimum wait per candidate in milliseconds. */
    const val DBUS_MIN_PORT_TIMEOUT_MS = 5

    /**
     * Collect candidates from complete socket tables, including headers.
     */
    fun dbusCandidatePorts(procNetTcp: List<String>): List<Int> =
        candidatePorts(procNetTcp).first

    /** Return the original bounded candidates and whether the table exceeded the budget. */
    internal fun candidatePorts(procNetTcp: List<String>): Pair<List<Int>, Boolean> {
        val listening = procNetTcp.drop(1).mapNotNull { line ->
            val fields = line.trim().split(Regex("\\s+"))
            if (fields.size <= 3 || fields[3] != "0A") return@mapNotNull null // Only consider listening sockets.
            fields[1].split(":").getOrNull(1)?.toIntOrNull(16)
        }
        val candidates = (listOf(FRIDA_DEFAULT_PORT) + listening)
            .filter { it in 1024..65535 }
            .distinct()
        return candidates.take(MAX_DBUS_PROBE_PORTS) to (candidates.size > MAX_DBUS_PROBE_PORTS)
    }

    /**
     * Divide the budget across candidates while respecting the minimum.
     */
    fun dbusPortTimeoutMs(budgetMs: Int, candidates: Int): Int =
        if (candidates <= 0) budgetMs else (budgetMs / candidates).coerceAtLeast(DBUS_MIN_PORT_TIMEOUT_MS)

    /** Standard authentication mechanisms. */
    private val KNOWN_DBUS_MECHANISMS = setOf("EXTERNAL", "DBUS_COOKIE_SHA1", "ANONYMOUS")

    private val DBUS_REJECTED_LINE = Regex("^REJECTED(?: [A-Z0-9_]+)+\r\n")

    /**
     * Validate direct authentication replies separately from upgraded connections.
     */
    fun isDBusAuthServerReply(reply: String): Boolean {
        if (!DBUS_REJECTED_LINE.containsMatchIn(reply)) return false
        return reply.substringAfter("REJECTED ").substringBefore("\r\n").split(' ').any { it in KNOWN_DBUS_MECHANISMS }
    }

    /** Initial authentication message. */
    const val DBUS_AUTH_HANDSHAKE = "\u0000AUTH\r\n"

    /**
     * Complete the header block if the initial request receives no reply.
     */
    const val HTTP_HEADER_END = "\r\n"

    /** Transport label for an upgraded connection. */
    const val TRANSPORT_WEBSOCKET = "websocket"

    /** Transport label for direct authentication. */
    const val TRANSPORT_DBUS_AUTH = "dbus-auth"

    private val HTTP_400_STATUS_LINE = Regex("^HTTP/1\\.[01] 400(?:[ \\t]|\\r\\n|$)")

    /**
     * An HTTP error alone is insufficient evidence. Require the second protocol check.
     */
    fun isHttpErrorReply(reply: String): Boolean = HTTP_400_STATUS_LINE.containsMatchIn(reply)

    /** RFC 6455 example nonce used for deterministic response validation. */
    private const val RFC6455_EXAMPLE_KEY = "dGhlIHNhbXBsZSBub25jZQ=="

    /** Expected response for the RFC example nonce. */
    const val RFC6455_EXAMPLE_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    /** Control endpoint upgrade request. */
    fun webSocketUpgradeRequest(port: Int): String =
        "GET /ws HTTP/1.1\r\n" +
            "Host: 127.0.0.1:$port\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: $RFC6455_EXAMPLE_KEY\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            "\r\n"

    private val HTTP_101_STATUS_LINE = Regex("^HTTP/1\\.[01] 101(?:[ \\t]|\\r\\n|$)")

    /**
     * Validate the status and required response headers. Ignore subsequent frames.
     */
    fun isWebSocketUpgradeReply(reply: String, expectedAccept: String = RFC6455_EXAMPLE_ACCEPT): Boolean {
        val lines = reply.substringBefore("\r\n\r\n").split("\r\n")
        if (!HTTP_101_STATUS_LINE.containsMatchIn(lines.first())) return false
        var upgraded = false
        var accepted = false
        for (line in lines.drop(1)) {
            val name = line.substringBefore(':', "").trim()
            val value = line.substringAfter(':', "").trim()
            when (name.lowercase()) {
                "upgrade" -> upgraded = value.equals("websocket", ignoreCase = true)
                "sec-websocket-accept" -> accepted = value == expectedAccept
            }
        }
        return upgraded && accepted
    }
}
