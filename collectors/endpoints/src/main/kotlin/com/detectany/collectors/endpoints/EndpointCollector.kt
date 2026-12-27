package com.detectany.collectors.endpoints

import com.detectany.compat.platform.Probe
import com.detectany.compat.platform.ProbeCap
import com.detectany.compat.platform.ProbeCapability
import com.detectany.compat.platform.PlatformEnv
import com.detectany.compat.platform.KernelVersion
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.model.SignatureEntries
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.TriplePathExecutor
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

/**
 * C4 inspects visible local endpoints subject to platform restrictions.
 */
class EndpointCollector @JvmOverloads constructor(
    private val unixReader: () -> List<String> = { java.io.File("/proc/net/unix").readLines() },
    private val executor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
    entries: List<SignatureEntries.SocketEntry> = defaultSocketEntries(),
    private val fileState: (String) -> PathState = { JniSyscallBackend.statSvc(it).state },
) : Collector {

    private val entries = entries.toList()
    override val id: CollectorId = CollectorId.C4_ENDPOINT

    enum class Table { RESTRICTED, READ_FAILED, READ }
    enum class Relation { NONE, EXACT, ABSTRACT, SUFFIX }
    class Observation internal constructor(
        val table: Table, val relations: List<Relation>, val files: List<PathState>,
    )

    fun observeOnce(expected: List<SignatureEntries.SocketEntry>): Observed {
        require(entries == expected && entries.size in 1..32)
        return Observed()
    }

    inner class Observed internal constructor() : Collector {
        override val id = this@EndpointCollector.id
        private val started = AtomicBoolean()
        @Volatile var observation: Observation? = null
            private set

        override fun collect(input: ScanInput): CollectorResult {
            if (!started.compareAndSet(false, true)) return CollectorResult(id, CollectorResult.Status.BLOCKED)
            return collectRound(input) { observation = it }
        }
    }

    override fun collect(input: ScanInput) = collectRound(input, null)

    private fun collectRound(input: ScanInput, observe: ((Observation) -> Unit)?): CollectorResult {
        val env = PlatformEnv(input.apiLevel, input.targetSdk, input.kernelRelease?.let(KernelVersion::parse))
        val cap = ProbeCap.status(Probe.PROC_NET_UNIX, env)
        val findings = mutableListOf<Finding>()
        val relations = if (observe != null) mutableListOf<Relation>() else null
        val files = if (observe != null) mutableListOf<PathState>() else null

        val table = if (cap.capability == ProbeCapability.ALLOWED) {
            try {
                findings += EndpointAnalyzer.analyzeUnix(unixReader(), entries, relations)
                Table.READ
            } catch (e: Throwable) {
                relations?.clear()
                Table.READ_FAILED
            }
        } else {
            Table.RESTRICTED
        }

        // Filesystem sockets remain observable independently of proc access.
        val fsEntries = entries.filter { it.name.startsWith("/") }
        for (entry in fsEntries) {
            val state = try {
                fileState(entry.name)
            } catch (_: Throwable) {
                PathState.INACCESSIBLE
            }
            files?.add(state)
            if (state == PathState.PRESENT) findings.add(entry.toFinding())
        }

        if (relations != null && files != null && input.tier == ScanTier.L2) {
            observe?.invoke(Observation(table, Collections.unmodifiableList(relations), Collections.unmodifiableList(files)))
        }
        return CollectorResult(
            collector = id,
            status = if (table == Table.READ) CollectorResult.Status.OK else CollectorResult.Status.DEGRADED,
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

    fun analyzeUnix(lines: List<String>, entries: List<SignatureEntries.SocketEntry>): List<Finding> =
        analyzeUnix(lines, entries, null)

    internal fun analyzeUnix(
        lines: List<String>, entries: List<SignatureEntries.SocketEntry>,
        relations: MutableList<EndpointCollector.Relation>?,
    ): List<Finding> {
        val paths = parsePaths(lines).toSet()
        return buildList {
            for (entry in entries) {
                val abstractName = "@${entry.name}"
                val suffix = "/${entry.name}"
                var relation = EndpointCollector.Relation.NONE
                val hit = paths.firstOrNull { path ->
                    relation = when {
                        path == entry.name -> EndpointCollector.Relation.EXACT
                        path == abstractName -> EndpointCollector.Relation.ABSTRACT
                        path.endsWith(suffix) -> EndpointCollector.Relation.SUFFIX
                        else -> EndpointCollector.Relation.NONE
                    }
                    relation != EndpointCollector.Relation.NONE
                }
                relations?.add(relation)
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
