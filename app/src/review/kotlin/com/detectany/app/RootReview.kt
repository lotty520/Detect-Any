package com.detectany.app

import com.detectany.collectors.fsprobe.MountInfoParser
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.collectors.fsprobe.selectLayout
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureDb
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.TriplePathExecutor
import java.util.Collections
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

// APR-NFR-001. This fixture is compiled only into host and instrumentation tests.
internal val moduleFixture = SignatureEntries.PathEntry(
    "component.kernelpatch.dir", "/sys/module/kernelpatch", null,
    Confidence.C, Finding.Category.ROOT_KERNEL,
)

internal enum class Layout { PRIMARY, ALTERNATE, ABSENT, UNKNOWN }

internal fun ReviewSnapshot.layout(
    includeAlternate: Boolean,
    db: SignatureDb = BundledSignatureDb.db,
): Layout {
    val pair = db.mountPair ?: return Layout.UNKNOWN
    if (version.db != db.version || version.tier == ScanTier.L1 || lines.isNullOrEmpty()) return Layout.UNKNOWN
    val rows = MountInfoParser.parse(lines)
    if (rows.size != lines.size) return Layout.UNKNOWN
    // Only the frozen v26 fixture supplies a test layout. Never resurrect a withdrawn update.
    val layouts = when {
        !includeAlternate -> emptyList()
        db === BundledSignatureDb.db && db.version == 26L ->
            listOf(pair.copy(parentPoint = "/sbin", childPoint = "/sbin/pts"))
        else -> db.mountPairAlternates.items.orEmpty()
    }
    val entries = BundledSignatureDb.toEntries(db.copy(mountPairAlternates = SignatureDb.AlternateLayouts(layouts)))
    val observation = entries.mountPair?.selectLayout(rows, true, entries.mountPairAlternates)
    return when {
        observation == null -> Layout.ABSENT
        observation.raw["mountPoint"] == pair.parentPoint -> Layout.PRIMARY
        else -> Layout.ALTERNATE
    }
}

internal enum class Visibility { OFF, DUPLICATE, DIRECTORY, OTHER, ABSENT, DENIED, FAILED, TIMEOUT }
internal data class DirectoryObservation(
    val state: Visibility,
    val nativeDiff: Boolean = false,
    val javaDiff: Boolean = false,
)

internal fun observeDirectory(
    input: ScanInput,
    paths: List<SignatureEntries.PathEntry>,
    executor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
): DirectoryObservation {
    if (input.tier == ScanTier.L1 || paths.isEmpty()) return DirectoryObservation(Visibility.OFF)
    if (paths.singleOrNull() != moduleFixture) return DirectoryObservation(Visibility.DUPLICATE)
    // No candidate goes into the production C1 list. Discard raw paths and diff details here.
    val row = PathProbeCollector(listOf(moduleFixture), executor).collect(input)
    val coverage = requireNotNull(PathCoverage.from(row))
    val state = when {
        coverage.failed > 0 -> Visibility.FAILED
        coverage.inaccessible > 0 -> Visibility.DENIED
        coverage.absent > 0 -> Visibility.ABSENT
        row.findings.withIndex().any { (i, f) ->
            f.ruleId == moduleFixture.id && f.confidence == Confidence.C && row.meta["root.$i"] == f.ruleId
        } -> Visibility.DIRECTORY
        else -> Visibility.OTHER
    }
    return DirectoryObservation(state, row.findings.any { it.confidence == Confidence.A },
        row.findings.any { it.confidence == Confidence.B })
}

internal data class ReviewVersion(val tier: ScanTier, val db: Long, val rules: Long)
internal data class ReviewSnapshot(
    val version: ReviewVersion,
    val lines: List<String>?,
    val stable: Boolean?,
    val directory: DirectoryObservation,
)

// Single use, one instance per main scan. Stability rereads still reach the actual reader.
internal class RootReview(private val read: () -> List<String>) {
    private var first: List<String>? = null
    private var stable: Boolean? = null
    private var started = false
    private var closed = false
    private var reads = 0
    private var completed = 0

    fun readMounts(): List<String> {
        synchronized(this) { if (started && !closed) reads++ }
        val lines = Collections.unmodifiableList(read().toList())
        synchronized(this) {
            if (started && !closed) {
                completed++
                if (first == null) first = lines else stable = stable != false && first == lines
            }
        }
        return lines
    }

    // SLM-NFR-001. No APR worker or second directory observation. Close on cancellation too.
    fun mountsOnly(scan: () -> com.detectany.core.engine.DetectionEngine.ScanReport?): MountWindow {
        synchronized(this) {
            check(!started)
            started = true
        }
        val report = try {
            scan()
        } finally {
            synchronized(this) { closed = true }
        }
        return MountWindow(report, first, stable, reads, completed == reads)
    }

    fun <T : Any> run(
        version: ReviewVersion,
        current: () -> ReviewVersion,
        observe: () -> DirectoryObservation,
        timeoutMs: Long = 1000,
        scan: () -> T?,
    ): Pair<T, ReviewSnapshot>? {
        synchronized(this) {
            check(!started)
            started = true
        }
        val start = System.nanoTime()
        val budget = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        val task = FutureTask {
            val value = observe()
            if (System.nanoTime() - start > budget) DirectoryObservation(Visibility.TIMEOUT) else value
        }
        Thread(task, "RootReview").apply { isDaemon = true }.start()
        try {
            val report = scan() ?: return null
            // Close the main input window before waiting for the independent candidate.
            synchronized(this) { closed = true }
            val directory = try {
                val remaining = budget - (System.nanoTime() - start)
                task.get(remaining.coerceAtLeast(0), TimeUnit.NANOSECONDS)
            } catch (_: TimeoutException) {
                DirectoryObservation(Visibility.TIMEOUT)
            }
            return if (current() != version) null else report to ReviewSnapshot(version, first, stable, directory)
        } finally {
            synchronized(this) { closed = true }
            task.cancel(true)
        }
    }
}
