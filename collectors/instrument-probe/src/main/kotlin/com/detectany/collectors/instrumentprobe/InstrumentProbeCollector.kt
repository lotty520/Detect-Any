package com.detectany.collectors.instrumentprobe

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.nativeplatform.ProcSelfReads
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * C9 combines process observations with local endpoint checks.
 */
class InstrumentProbeCollector(
    private val mapsLines: () -> List<String> = { ProcSelfReads.readLines("/proc/self/maps") },
    private val threadComms: () -> List<String> = { ProcSelfReads.threadComms() },
    /** Inject candidates to support host tests. */
    private val dbusPorts: (() -> List<Int>)? = null,
    /** Total handshake budget in milliseconds. Tests may allow additional time. */
    private val dbusBudgetMs: Int = C9Analyzer.DBUS_PROBE_BUDGET_MS,
) : Collector {

    override val id: CollectorId = CollectorId.C9_INSTRUMENTATION

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        val quality = linkedMapOf<String, String>()
        var snapshot: List<String>? = null
        fun maps(key: String): List<String> {
            val lines = snapshot ?: runCatching { mapsLines() }.getOrDefault(emptyList())
            val state = when {
                lines.none { it.isNotBlank() } -> "UNAVAILABLE"
                lines.sumOf { it.length.toLong() + 1 } > ProcSelfReads.MAX_FILE -> "PARTIAL"
                else -> "OK"
            }
            quality[key] = state
            if (state != "UNAVAILABLE") snapshot = lines
            return lines
        }
        fun threads(key: String): List<String> {
            val names = runCatching { threadComms() }.getOrDefault(emptyList())
            quality[key] = when {
                names.none { it.isNotBlank() } -> "UNAVAILABLE"
                names.any { it.isBlank() } -> "PARTIAL"
                else -> "OK"
            }
            return names
        }
        val names = scanMapsForStrings(maps("mapsRead"))
        findings += names
        findings += scanThreadNames(threads("threadsRead"))
        findings += scanRwxPages(maps("rwxRead"))
        findings += scanExternalExecMappings(maps("externalRead"), names)
        findings += scanGlibThreads(threads("glibRead"))
        val endpoints = probeDbusPorts(input.apiLevel)
        quality["endpointRead"] = endpoints.state
        endpoints.hit?.let { findings += it }
        val status = when {
            findings.isEmpty() && quality.values.all { it == "UNAVAILABLE" || it == "NOT_PLANNED" } ->
                CollectorResult.Status.BLOCKED
            quality.values.any { it == "UNAVAILABLE" || it == "PARTIAL" } -> CollectorResult.Status.DEGRADED
            else -> CollectorResult.Status.OK
        }
        CollectorResult(id, status, findings, quality + mapOf(
            "mapsHits" to names.size.toString(),
            "threadHits" to findings.count { it.ruleId.startsWith("frida.thread.") }.toString(),
            "rwxHits" to findings.count { it.ruleId.startsWith("frida.rwx.") }.toString(),
            "externalHits" to findings.count { it.ruleId == "frida.external_mapping" }.toString(),
            "glibHits" to findings.count { it.ruleId == "frida.glib_threads" }.toString(),
            "dbusHits" to if (endpoints.hit == null) "0" else "1",
        ))
    } catch (e: Throwable) {
        CollectorResult(id, CollectorResult.Status.BLOCKED, meta = mapOf("error" to e.javaClass.simpleName))
    }

    // Inspect memory maps.

    private val MAPS_KEYWORDS = listOf(
        "frida-agent" to "frida",
        "linjector" to "frida",
        "frida-gadget" to "frida",
        "frida-server" to "frida",
        "libfrida" to "frida",
        "KittyMemory" to "modmenu",
        "libdobby" to "modmenu",
    )

    private fun scanMapsForStrings(maps: List<String>): List<Finding> {
        // Only a rule ID leaves this method. Never retain the matching path or address.
        val primary = mutableMapOf<Int, String>()
        return MAPS_KEYWORDS.mapNotNull { (keyword, framework) ->
            val rule = "frida.maps.$keyword"
            val matches = maps.indices.filter { maps[it].contains(keyword, ignoreCase = true) }
            if (matches.isEmpty()) return@mapNotNull null
            val shared = if (matches.all { it in primary }) primary[matches.first()] else null
            for (index in matches) primary.putIfAbsent(index, rule)
            Finding(
                ruleId = rule, collector = id, confidence = Confidence.B,
                category = if (framework == "modmenu") Finding.Category.OVERLAY_INJECTION else Finding.Category.INSTRUMENTATION,
                framework = framework,
                detail = "maps contains $keyword mapping",
                raw = mapOf("keyword" to keyword) + sharedOrigin(shared),
            )
        }
    }

    private fun sharedOrigin(rule: String?) =
        if (rule == null) emptyMap() else mapOf("sameMappingAs" to rule)

    // Inspect thread names.

    private val THREAD_NAMES = listOf(
        "gum-js-loop" to "frida",  // Tool-specific name.
        "pool-frida" to "frida",    // Tool-specific name.
        // One GLib thread alone is common in legitimate apps.
    )

    private fun scanThreadNames(threads: List<String>): List<Finding> {

        return THREAD_NAMES.mapNotNull { (name, framework) ->
            if (threads.contains(name)) {
                Finding(
                    ruleId = "frida.thread.$name",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.INSTRUMENTATION,
                    framework = framework,
                    detail = "Frida thread found in thread list: $name",
                    raw = mapOf("thread" to name),
                )
            } else null
        }
    }

    // Consider both the count and total size of unnamed executable regions.

    private fun scanRwxPages(maps: List<String>): List<Finding> {
        val cov = C9Analyzer.anonRwxCoverage(maps)
        return if (cov.hit) {
            listOf(
                Finding(
                    ruleId = "frida.rwx.anon_clusters",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.INSTRUMENTATION,
                    framework = null,
                    detail = "${cov.regions} anonymous RWX regions (${cov.bytes / 1024}KB) observed at sample time",
                    raw = mapOf("regions" to cov.regions.toString(), "totalKb" to (cov.bytes / 1024).toString()),
                ),
            )
        } else emptyList()
    }

    // Check the origin of executable mappings independently of file names.

    private fun scanExternalExecMappings(maps: List<String>, names: List<Finding>): List<Finding> {
        // A separate external mapping counts independently regardless of input order.
        var shared: Finding? = null
        for (path in C9Analyzer.externalExecPaths(maps)) {
            val match = names.firstOrNull { path.contains(it.raw.getValue("keyword"), ignoreCase = true) }
                ?: return externalFinding(null)
            if (shared == null) shared = match
        }
        return if (shared == null) emptyList() else externalFinding(shared)
    }

    private fun externalFinding(shared: Finding?): List<Finding> {
        return listOf(Finding(
            ruleId = "frida.external_mapping", collector = id, confidence = Confidence.B,
            category = Finding.Category.INSTRUMENTATION, framework = null,
            detail = "Executable mapping observed outside the application directory.",
            raw = sharedOrigin(shared?.raw?.get("sameMappingAs") ?: shared?.ruleId),
        ))
    }

    // Correlate GLib threads within the same scan.
    private fun scanGlibThreads(threads: List<String>): List<Finding> {
        return if (C9Analyzer.hasGlibPair(threads)) {
            listOf(
                Finding(
                    ruleId = "frida.glib_threads",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.INSTRUMENTATION,
                    framework = null,
                    detail = "GLib main loop + D-Bus helper threads coexist (gmain+gdbus) at sample time",
                    raw = mapOf("gmain" to "1", "gdbus" to "1"),
                ),
            )
        } else emptyList()
    }

    // Distinguish direct authentication from an HTTP upgrade. A generic HTTP response cannot confirm
    // a match.

    private data class Endpoints(val state: String, val hit: Finding? = null)

    private fun probeDbusPorts(api: Int): Endpoints {
        var state = "OK"
        val ports = if (dbusPorts != null) {
            runCatching(dbusPorts).getOrNull() ?: return Endpoints("UNAVAILABLE")
        } else {
            val table = runCatching { File("/proc/net/tcp").readLines() }.getOrNull()
            if (table.isNullOrEmpty()) {
                // The standard Android 10+ scope still includes the default endpoint.
                state = if (api >= 29) "DEFAULT_ONLY" else "PARTIAL"
                listOf(C9Analyzer.FRIDA_DEFAULT_PORT)
            } else {
                val (candidates, truncated) = C9Analyzer.candidatePorts(table)
                if (truncated) state = "PARTIAL"
                candidates
            }
        }
        if (ports.isEmpty()) return Endpoints("NOT_PLANNED")
        var anyCompleted = false
        val timeoutMs = C9Analyzer.dbusPortTimeoutMs(dbusBudgetMs, ports.size)
        for (port in ports) {
            if (port !in 1..65535) {
                state = "PARTIAL"
                continue
            }
            val transport = try {
                fridaControlTransport(port, timeoutMs)
            } catch (failure: ConnectException) {
                if (failure.message?.contains("refused", ignoreCase = true) == true) {
                    anyCompleted = true
                } else {
                    state = "PARTIAL"
                }
                continue
            } catch (_: IOException) {
                state = "PARTIAL"
                continue
            } catch (_: SecurityException) {
                state = "PARTIAL"
                continue
            }
            anyCompleted = true
            if (transport == null) continue
            return Endpoints(state, Finding(
                ruleId = "frida.dbus.port$port",
                collector = id,
                confidence = Confidence.B,
                category = Finding.Category.INSTRUMENTATION,
                framework = "frida",
                detail = when (transport) {
                    C9Analyzer.TRANSPORT_WEBSOCKET ->
                        "Port $port answered the D-Bus handshake with HTTP 400 and upgraded /ws to WebSocket (compatible local endpoint)"
                    else ->
                        "Port $port responded to the Frida D-Bus protocol handshake with a REJECTED mechanism list (legacy transport)"
                },
                raw = mapOf("port" to port.toString(), "transport" to transport),
            ))
        }
        return Endpoints(if (anyCompleted) state else "UNAVAILABLE")
    }

    /**
     * Return the confirmed transport or null. Respect the candidate timeout.
     */
    private fun fridaControlTransport(port: Int, timeoutMs: Int): String? {
        val reply = dbusHandshakeReply(port, timeoutMs) ?: throw IOException("Incomplete reply")
        return when {
            C9Analyzer.isDBusAuthServerReply(reply) -> C9Analyzer.TRANSPORT_DBUS_AUTH
            C9Analyzer.isHttpErrorReply(reply) -> {
                val upgrade = webSocketUpgradeReply(port, timeoutMs) ?: throw IOException("Incomplete upgrade")
                val confirmed = C9Analyzer.isWebSocketUpgradeReply(upgrade)
                if (confirmed) C9Analyzer.TRANSPORT_WEBSOCKET else null
            }
            else -> null
        }
    }

    /**
     * Read the initial reply. EOF and timeout leave the result unconfirmed.
     */
    private fun dbusHandshakeReply(port: Int, timeoutMs: Int): String? = run {
        Socket().use { socket ->
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            val input = socket.getInputStream()
            val output = socket.getOutputStream()
            output.write(C9Analyzer.DBUS_AUTH_HANDSHAKE.toByteArray(Charsets.ISO_8859_1))
            output.flush()
            var reply = readSegment(input)
            if (reply == null) {
                output.write(C9Analyzer.HTTP_HEADER_END.toByteArray(Charsets.ISO_8859_1))
                output.flush()
                reply = readSegment(input)
            }
            reply
        }
    }

    /**
     * Use a separate connection for the upgrade and require complete headers.
     */
    private fun webSocketUpgradeReply(port: Int, timeoutMs: Int): String? = run {
        Socket().use { socket ->
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            socket.getOutputStream().apply {
                write(C9Analyzer.webSocketUpgradeRequest(port).toByteArray(Charsets.ISO_8859_1)); flush()
            }
            val input = socket.getInputStream()
            val received = ByteArrayOutputStream()
            val buf = ByteArray(256)
            while (received.size() < 1024) {
                val n = input.read(buf)
                if (n <= 0) break
                received.write(buf, 0, n)
                if (received.toString("ISO-8859-1").contains("\r\n\r\n")) break
            }
            received.toString("ISO-8859-1").takeIf { it.contains("\r\n\r\n") }
        }
    }

    /** Decode a bounded initial read with a byte-preserving character set. */
    private fun readSegment(input: InputStream): String? = try {
        val buf = ByteArray(256)
        val n = input.read(buf)
        if (n > 0) String(buf, 0, n, Charsets.ISO_8859_1) else null
    } catch (timedOut: SocketTimeoutException) {
        null
    }
}
