package com.detectany.app

import com.detectany.collectors.fsprobe.MountEntry
import com.detectany.collectors.fsprobe.MountInfoParser
import com.detectany.core.engine.DetectionEngine.ScanReport
import com.detectany.core.model.CollectorId.C2_MOUNT
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanTier

internal class MountWindow(
    val report: ScanReport?, val lines: List<String>?, val stable: Boolean?, val reads: Int, val complete: Boolean,
)

internal enum class SlmMode { OFF, OVERLAY, FILE, BOTH }
internal enum class SlmTarget(val path: String) {
    O1("/system"), O2("/system/etc"), F1("/system/etc/hosts")
}

internal enum class SlmReason {
    OFF, CANCELLED, VERSION, UNAVAILABLE, CHANGED, LIMIT, MALFORMED, AMBIGUOUS, HIDDEN, ABSENT,
    WRITABLE, OTHER, TYPE, ANCHOR, RELATIVE, STRUCTURE, ORIGINAL, FILE_UNKNOWN,
    LAYERED, NOT_RO, UNVERIFIED
}

// Only the callback passed to this scan owns this window. No report/snapshot join by index.
internal const val SLM_BASE = "3037f37ea5577bf2c5697aade2678bbd679dcd75e5731a5dad16b59be5b62b35"
internal fun baselineMatches(build: String, version: ReviewVersion) =
    build == SLM_BASE && version.db == 26L && version.rules == 4L

internal class SystemlessReview(
    private val mode: SlmMode,
    private val read: () -> List<String>,
    private val version: () -> ReviewVersion,
    private val build: () -> String,
) {
    private val used = java.util.concurrent.atomic.AtomicBoolean()

    fun run(scan: (() -> List<String>) -> ScanReport?): SlmRound {
        check(used.compareAndSet(false, true))
        val start = version()
        val initial = build()
        if (mode == SlmMode.OFF || start.tier == ScanTier.L1) {
            return SlmRound(scan(read), mode, SlmReason.OFF)
        }
        val capture = RootReview(read)
        val window = capture.mountsOnly { scan(capture::readMounts) }
        val report = window.report
        val row = report?.collectorResults?.singleOrNull { it.collector == C2_MOUNT }
        val lines = window.lines
        val failure = when {
            report == null -> SlmReason.CANCELLED
            start != version() || start.tier != report.tier || initial != build() -> SlmReason.VERSION
            row == null || row.status == CollectorResult.Status.BLOCKED || !report.coverage.planValid ||
                lines.isNullOrEmpty() || !window.complete -> SlmReason.UNAVAILABLE
            window.stable == false -> SlmReason.CHANGED
            row.meta["mounts"]?.toIntOrNull() != lines.size -> SlmReason.MALFORMED
            else -> null
        }
        if (failure != null) return SlmRound(report, mode, failure, window.reads)
        val table = MountIndex.parse(requireNotNull(lines))
        return SlmRound(report, mode, table.failure, window.reads, table, window.stable,
            table.failure == null && baselineMatches(initial, start))
    }
}

internal class SlmRound(
    val report: ScanReport?, val mode: SlmMode, val failure: SlmReason?, val reads: Int = 0,
    val table: MountIndex? = null, val stable: Boolean? = null,
    val baseline: Boolean = false,
)

internal class MountIndex private constructor(rows: List<MountEntry>, val failure: SlmReason?) {
    private val points = rows.groupBy { it.mountPoint }
    private val ids = rows.associateBy { it.mountId }
    private val children = rows.groupBy { it.parentId }
    fun at(point: String) = points[point].orEmpty()

    // Walk each path prefix, following only direct edges from the currently visible layer.
    // Hidden branches cannot supply evidence even if the child name occurs only once.
    fun visibility(point: String): SlmReason? {
        failure?.let { return it }
        val roots = at("/")
        var parent = roots.singleOrNull { it.parentId == it.mountId || it.parentId !in ids }
            ?: return SlmReason.AMBIGUOUS
        val parts = if (point == "/") emptyList() else point.drop(1).split('/')
        var prefix = ""
        for (part in listOf("") + parts) {
            if (part.isNotEmpty()) prefix += "/$part"
            val path = prefix.ifEmpty { "/" }
            val rows = at(path)
            if (rows.isEmpty()) continue
            if (path == point && rows.size != 1) return SlmReason.AMBIGUOUS
            if (path != "/") {
                val branch = rows.filter { it.parentId == parent.mountId }
                if (branch.isEmpty()) return SlmReason.HIDDEN
                parent = branch.singleOrNull() ?: return SlmReason.AMBIGUOUS
            }
            while (true) {
                val next = children[parent.mountId].orEmpty().filter {
                    it.mountPoint == path && it.mountId != parent.mountId
                }
                if (next.isEmpty()) break
                parent = next.singleOrNull() ?: return SlmReason.AMBIGUOUS
            }
        }
        return if (at(point).isEmpty()) SlmReason.ABSENT else null
    }

    companion object {
        const val ROWS = 4096
        const val WIDTH = 16384
        const val TOTAL = 2097152
        const val LAYERS = 64
        private val fields = Regex("""\s+""")
        private val badEscape = Regex("""\\(?!040|011|012|134)""")

        fun parse(lines: List<String>): MountIndex {
            fun fail(reason: SlmReason) = MountIndex(emptyList(), reason)
            if (lines.isEmpty()) return fail(SlmReason.UNAVAILABLE)
            if (lines.size > ROWS || lines.any { it.length > WIDTH } || lines.sumOf { it.length } > TOTAL)
                return fail(SlmReason.LIMIT)
            val rows = ArrayList<MountEntry>(lines.size)
            val ids = mutableMapOf<Long, MountEntry>()
            for (line in lines) {
                val e = MountInfoParser.parseLine(line) ?: return fail(SlmReason.MALFORMED)
                if (line.substringAfterLast(" - ").split(fields).size != 3 ||
                    e.mountId <= 0 || e.parentId < 0 || e.fstype.isBlank() ||
                    listOf(e.root, e.mountPoint).any { !it.startsWith('/') || it.contains("//") ||
                        it.split('/').any { s -> s == "." || s == ".." } } ||
                    badEscape.containsMatchIn(line.substringBefore(" - ")) || line.any { it < ' ' }
                ) return fail(SlmReason.MALFORMED)
                if (ids.put(e.mountId, e) != null) return fail(SlmReason.AMBIGUOUS)
                rows.add(e)
            }
            // Memoize validated chains. A root's external parent may be outside this view.
            val checked = mutableSetOf<Long>()
            for (entry in rows) {
                if (entry.mountId in checked) continue
                var e = entry
                val chain = mutableSetOf<Long>()
                while (e.mountId !in checked) {
                    if (!chain.add(e.mountId)) return fail(SlmReason.AMBIGUOUS)
                    val parent = ids[e.parentId]
                    if (e.mountPoint == "/" && (parent == null || parent === e)) break
                    if (parent == null || (parent.mountPoint != e.mountPoint && parent.mountPoint != "/" &&
                            !e.mountPoint.startsWith(parent.mountPoint + "/"))) return fail(SlmReason.AMBIGUOUS)
                    e = parent
                }
                checked.addAll(chain)
            }
            return MountIndex(rows, null)
        }
    }
}
