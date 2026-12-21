package com.detectany.collectors.endpoints

import com.detectany.compat.platform.Probe
import com.detectany.compat.platform.ProbeCap
import com.detectany.compat.platform.PlatformEnv
import com.detectany.compat.platform.KernelVersion
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.SignatureEntries
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.core.nativeplatform.parseStatArray

/**
 * C4 inspects visible local endpoints subject to platform restrictions.
 */
class EndpointCollector(
    private val unixReader: () -> List<String> = { java.io.File("/proc/net/unix").readLines() },
    private val executor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
    private val entries: List<SignatureEntries.SocketEntry> = defaultSocketEntries(),
) : Collector {

    override val id: CollectorId = CollectorId.C4_ENDPOINT

    override fun collect(input: ScanInput): CollectorResult {
        val env = PlatformEnv(input.apiLevel, input.targetSdk, input.kernelRelease?.let(KernelVersion::parse))
        val cap = ProbeCap.status(Probe.PROC_NET_UNIX, env)
        val findings = mutableListOf<Finding>()
        var status = CollectorResult.Status.OK

        if (cap.capability == com.detectany.compat.platform.ProbeCapability.ALLOWED) {
            try {
                findings += EndpointAnalyzer.analyzeUnix(unixReader(), entries)
            } catch (e: Throwable) {
                status = CollectorResult.Status.DEGRADED
            }
        } else {
            // Expose reduced coverage when access is restricted.
            status = CollectorResult.Status.DEGRADED
        }

        // Filesystem sockets remain observable independently of proc access.
        val fsEntries = entries.filter { it.name.startsWith("/") }
        for (entry in fsEntries) {
            try {
                if (parseStatArray(SyscallJni.statSvc(entry.name)).exists) {
                    findings.add(entry.toFinding())
                }
            } catch (_: Throwable) {
            }
        }

        return CollectorResult(
            collector = id,
            status = status,
            findings = findings,
            meta = mapOf("unixGate" to cap.capability.name, "fsProbed" to fsEntries.size.toString()),
        )
    }

    private fun SignatureEntries.SocketEntry.toFinding() = Finding(
        ruleId = id,
        collector = CollectorId.C4_ENDPOINT,
        confidence = confidence,
        category = category,
        framework = framework,
        detail = "socket hit: $name",
        raw = mapOf("name" to name),
    )
}

/** Parse Unix socket rows without platform dependencies. */
object EndpointAnalyzer {

    /** The optional path occupies column eight. */
    fun parsePaths(lines: List<String>): List<String> = lines
        .drop(1)
        .map { it.trim().split(Regex("\\s+")) }
        .filter { it.size >= 8 }
        .map { it[7] }

    fun analyzeUnix(lines: List<String>, entries: List<SignatureEntries.SocketEntry>): List<Finding> {
        val paths = parsePaths(lines).toSet()
        return buildList {
            for (entry in entries) {
                val hit = paths.firstOrNull { p ->
                    // Abstract names start with @ and filesystem paths with a slash.
                    p == entry.name || p == "@${entry.name}" || p.endsWith("/${entry.name}") ||
                        (entry.name.startsWith("/") && p == entry.name)
                }
                if (hit != null) {
                    add(
                        Finding(
                            ruleId = entry.id,
                            collector = CollectorId.C4_ENDPOINT,
                            confidence = entry.confidence,
                            category = entry.category,
                            framework = entry.framework,
                            detail = "/proc/net/unix hit: $hit",
                            raw = mapOf("hit" to hit),
                        ),
                    )
                }
            }
        }
    }
}

internal fun defaultSocketEntries(): List<SignatureEntries.SocketEntry> = listOf(
    // Versioned daemon entries.
    SignatureEntries.SocketEntry("sock.ksud", "ksud", "ksu", Confidence.C, Finding.Category.ROOT_KERNEL),
    // Zygisk service entries.
    SignatureEntries.SocketEntry("sock.zygiskd", "zygiskd", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.SocketEntry("sock.zygiskd64", "zygiskd64", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    // LSPosed family.
    SignatureEntries.SocketEntry("sock.lsposed", "lsposed", "lsposed", Confidence.C, Finding.Category.HOOK),
    SignatureEntries.SocketEntry("sock.sandhook", "sandhook", null, Confidence.C, Finding.Category.HOOK),
    // Filesystem socket entries.
    SignatureEntries.SocketEntry("sock.fs.zygisk_monitor", "/debug_ramdisk/zygisk/monitor.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.SocketEntry("sock.fs.zygisk_zygisk", "/debug_ramdisk/zygisk/zygisk.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.SocketEntry("sock.fs.zygisk_cp64", "/dev/zygisk/cp64.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.SocketEntry("sock.fs.zygisk_cp32", "/dev/zygisk/cp32.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.SocketEntry("sock.fs.magisk_socket", "/debug_ramdisk/.magisk/socket", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
)
