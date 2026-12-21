package com.detectany.collectors.instrumentprobe

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * C9 combines process observations with local endpoint checks.
 */
class InstrumentProbeCollector(
    private val mapsLines: () -> List<String> = { com.detectany.core.nativeplatform.ProcSelfReads.readLines("/proc/self/maps") },
    private val threadComms: () -> List<String> = { com.detectany.core.nativeplatform.ProcSelfReads.threadComms() },
    /** Inject candidates to support host tests. */
    private val dbusPorts: () -> List<Int> = {
        C9Analyzer.dbusCandidatePorts(runCatching { File("/proc/net/tcp").readLines() }.getOrDefault(emptyList()))
    },
    /** Total handshake budget in milliseconds. Tests may allow additional time. */
    private val dbusBudgetMs: Int = C9Analyzer.DBUS_PROBE_BUDGET_MS,
) : Collector {

    override val id: CollectorId = CollectorId.C9_INSTRUMENTATION

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        // A failed read must not suppress later probes. Only reuse a successful
        // snapshot within this call, including when the same collector runs concurrently.
        var snapshot: List<String>? = null
        fun maps(): List<String> = snapshot ?: runCatching { mapsLines() }.getOrDefault(emptyList())
            .also { if (it.isNotEmpty()) snapshot = it }
        findings += scanMapsForStrings(maps())
        findings += scanThreadNames()
        findings += scanRwxPages(maps())
        findings += scanExternalExecMappings(maps())
        findings += scanGlibThreads()
        findings += probeDbusPorts()
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "mapsHits" to findings.count { it.ruleId.startsWith("frida.maps") }.toString(),
                "threadHits" to findings.count { it.ruleId.startsWith("frida.thread") }.toString(),
                "rwxHits" to findings.count { it.ruleId.startsWith("frida.rwx") }.toString(),
                "dbusHits" to findings.count { it.ruleId.startsWith("frida.dbus") }.toString(),
            ),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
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
        return MAPS_KEYWORDS.mapNotNull { (keyword, framework) ->
            if (maps.any { it.contains(keyword, ignoreCase = true) }) {
                Finding(
                    ruleId = "frida.maps.$keyword",
                    collector = id,
                    confidence = Confidence.B,
                    category = if (framework == "modmenu") Finding.Category.OVERLAY_INJECTION else Finding.Category.INSTRUMENTATION,
                    framework = framework,
                    detail = "maps contains $keyword mapping",
                    raw = mapOf("keyword" to keyword),
                )
            } else null
        }
    }

    // Inspect thread names.

    private val THREAD_NAMES = listOf(
        "gum-js-loop" to "frida",  // Tool-specific name.
        "pool-frida" to "frida",    // Tool-specific name.
        // One GLib thread alone is common in legitimate apps.
    )

    private fun scanThreadNames(): List<Finding> {
        val threads = runCatching { threadComms() }.getOrDefault(emptyList())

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
                    detail = "${cov.regions} anonymous RWX regions (${cov.bytes / 1024}KB) — runtime code-generation footprint (gum/agent); zero on clean app/Chrome baseline",
                    raw = mapOf("regions" to cov.regions.toString(), "totalKb" to (cov.bytes / 1024).toString()),
                ),
            )
        } else emptyList()
    }

    // Check the origin of executable mappings independently of file names.

    private fun scanExternalExecMappings(maps: List<String>): List<Finding> {
        val path = C9Analyzer.externalExecMapping(maps)
        return if (path != null) {
            listOf(
                Finding(
                    ruleId = "frida.external_mapping",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.INSTRUMENTATION,
                    framework = null,
                    detail = "Executable mapping from external storage path (untrusted_app cannot legally load these; injection artifact): $path",
                    raw = mapOf("path" to path.hashCode().toString()),
                ),
            )
        } else emptyList()
    }

    // Correlate GLib threads within the same scan.
    private fun scanGlibThreads(): List<Finding> {
        val threads = runCatching { threadComms() }.getOrDefault(emptyList())
        return if (C9Analyzer.hasGlibPair(threads)) {
            listOf(
                Finding(
                    ruleId = "frida.glib_threads",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.INSTRUMENTATION,
                    framework = null,
                    detail = "GLib main loop + D-Bus helper threads coexist (gmain+gdbus) — frida/gadget runtime fingerprint; zero on 3-vendor clean baseline",
                    raw = mapOf("gmain" to "1", "gdbus" to "1"),
                ),
            )
        } else emptyList()
    }

    // Distinguish direct authentication from an HTTP upgrade. A generic HTTP response cannot confirm
    // a match.

    private fun probeDbusPorts(): List<Finding> {
        val ports = runCatching { dbusPorts() }.getOrDefault(emptyList())
        if (ports.isEmpty()) return emptyList()
        val timeoutMs = C9Analyzer.dbusPortTimeoutMs(dbusBudgetMs, ports.size)
        val findings = mutableListOf<Finding>()
        for (port in ports) {
            val transport = fridaControlTransport(port, timeoutMs) ?: continue
            findings += Finding(
                ruleId = "frida.dbus.port$port",
                collector = id,
                confidence = Confidence.B,
                category = Finding.Category.INSTRUMENTATION,
                framework = "frida",
                detail = when (transport) {
                    C9Analyzer.TRANSPORT_WEBSOCKET ->
                        "Port $port answered the D-Bus handshake with HTTP 400 and upgraded /ws to WebSocket (Frida control endpoint)"
                    else ->
                        "Port $port responded to the Frida D-Bus protocol handshake with a REJECTED mechanism list (legacy transport)"
                },
                raw = mapOf("port" to port.toString(), "transport" to transport),
            )
            break // Stop after the first confirmed response.
        }
        return findings
    }

    /**
     * Return the confirmed transport or null. Respect the candidate timeout.
     */
    private fun fridaControlTransport(port: Int, timeoutMs: Int): String? {
        val reply = dbusHandshakeReply(port, timeoutMs) ?: return null
        return when {
            C9Analyzer.isDBusAuthServerReply(reply) -> C9Analyzer.TRANSPORT_DBUS_AUTH
            C9Analyzer.isHttpErrorReply(reply) -> {
                val confirmed = webSocketUpgradeReply(port, timeoutMs)
                    ?.let { C9Analyzer.isWebSocketUpgradeReply(it) } == true
                if (confirmed) C9Analyzer.TRANSPORT_WEBSOCKET else null
            }
            else -> null
        }
    }

    /**
     * Read the initial reply. EOF and timeout leave the result unconfirmed.
     */
    private fun dbusHandshakeReply(port: Int, timeoutMs: Int): String? = runCatching {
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
    }.getOrDefault(null)

    /**
     * Use a separate connection for the upgrade and require complete headers.
     */
    private fun webSocketUpgradeReply(port: Int, timeoutMs: Int): String? = runCatching {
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
    }.getOrDefault(null)

    /** Decode a bounded initial read with a byte-preserving character set. */
    private fun readSegment(input: InputStream): String? = try {
        val buf = ByteArray(256)
        val n = input.read(buf)
        if (n > 0) String(buf, 0, n, Charsets.ISO_8859_1) else null
    } catch (timedOut: SocketTimeoutException) {
        null
    }
}
