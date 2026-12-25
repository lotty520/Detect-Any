package com.detectany.collectors.fsprobe

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.model.SignatureEntries
import com.detectany.core.nativeplatform.parseStatArray
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.core.nativeplatform.TriplePathExecutor
import java.security.KeyStore

/**
 * C1 compares path observations and applies signature grades.
 */
class PathProbeCollector(
    private val paths: List<SignatureEntries.PathEntry> = defaultPathEntries(),
    private val executor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
) : Collector {

    override val id: CollectorId = CollectorId.C1_PATH

    override fun collect(input: ScanInput): CollectorResult {
        // Limit quick scans to the configured subset to reduce repeated calls.
        val effective = if (input.tier == com.detectany.core.model.ScanTier.L1) {
            paths.filter { it.confidence != com.detectany.core.model.Confidence.C }
        } else paths
        val findings = mutableListOf<Finding>()
        val moduleMeta = mutableMapOf<String, String>()
        var present = 0
        var absent = 0
        var failed = 0
        for (entry in effective) {
            val diff = try {
                executor.probe(entry.path)
            } catch (_: Throwable) {
                failed++
                continue
            }
            when (diff.svc.state) {
                PathState.PRESENT -> present++
                PathState.ABSENT -> absent++
                PathState.INACCESSIBLE -> {
                    if ((diff.svc as? StatOutcome.Errno)?.permissionDenied != true) failed++
                    continue
                }
            }
            // Differences between independent implementations can indicate inconsistent
            // observations.
            diff.svcVsLibc?.let { m ->
                findings.add(
                    Finding(
                        ruleId = "triple.svc_libc.${entry.id}",
                        collector = id,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "libc vs svc result mismatch for ${entry.path} (${m.kind}: ${m.detail})",
                        raw = mapOf("path" to entry.path, "kind" to m.kind.name, "detail" to m.detail),
                    ),
                )
            }
            diff.javaVsNative?.let { m ->
                findings.add(
                    Finding(
                        ruleId = "triple.java_native.${entry.id}",
                        collector = id,
                        confidence = Confidence.B,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "Java API vs native result mismatch for ${entry.path} (${m.kind})",
                        raw = mapOf("path" to entry.path, "kind" to m.kind.name),
                    ),
                )
            }
            // Use the direct result for existence checks without coupling analysis to JNI.
            val moduleDirectory = entry.path.substringBeforeLast('/') == "/sys/module"
            val stat = diff.svc as? StatOutcome.Ok ?: continue
            // A visible directory or inert file counts towards coverage only.
            if (entry.id.startsWith("path.su.") &&
                ((stat.mode and 0xf000L) != 0x8000L || (stat.mode and 0x49L) == 0L)
            ) continue
            if (!moduleDirectory || (stat.mode and 0xf000L) == 0x4000L) {
                findings.add(
                    Finding(
                        ruleId = entry.id,
                        collector = id,
                        confidence = entry.confidence,
                        category = entry.category,
                        framework = entry.framework,
                        detail = if (moduleDirectory) "Kernel module directory visible at ${entry.path}"
                            else "Signature path exists: ${entry.path}",
                        raw = mapOf("path" to entry.path),
                    ),
                )
                // ROOT-FR-009: bind the observed directory to its actual finding, after any diffs.
                if (moduleDirectory && effective.count { it.id == entry.id || it.path == entry.path } == 1) {
                    moduleMeta["root.${findings.lastIndex}"] = entry.id
                }
            }
        }
        val coverage = PathCoverage(present, absent, effective.size - present - absent, failed)
        return CollectorResult(
            collector = id,
            status = coverage.status,
            findings = findings,
            meta = coverage.toMeta() + moduleMeta,
        )
    }
}

/**
 * C2 checks mounts, device numbers, registered filesystems and system CA profiles.
 */
class MountCollector(
    private val mountInfoReader: () -> List<String> = { java.io.File("/proc/self/mountinfo").readLines() },
    private val filesystemsReader: () -> List<String> = { java.io.File("/proc/filesystems").readLines() },
    private val fsEntries: List<SignatureEntries.FilesystemEntry> = defaultFsEntries(),
    // Apply a model baseline only when available.
    private val baselineLookup: (String) -> SignatureEntries.DeviceBaselineEntry? = { null },
    private val analyzer: MountAnalyzer = MountAnalyzer(),
    private val deviceModel: () -> String = { android.os.Build.MODEL ?: "" }, // Build.MODEL may be null in host tests.
    private val stDevPaths: List<String> = listOf("/dev", "/proc", "/sys", "/dev/pts"),
    private val statSampler: (String) -> Long? = { path ->
        runCatching { parseStatArray(SyscallJni.statSvc(path)) as? com.detectany.core.nativeplatform.StatOutcome.Ok }
            .getOrNull()?.dev
    },
    private val pathEntries: List<SignatureEntries.PathEntry> = emptyList(),
    private val caMatcher: ((javax.security.auth.x500.X500Principal) -> String?)? = null,
    private val caStore: () -> KeyStore = { KeyStore.getInstance("AndroidCAStore").apply { load(null) } },
    private val overlaySources: Map<String, String> = emptyMap(),
    private val statfsSampler: (String) -> LongArray = { SyscallJni.statfsSvc(it) },
    private val mountPair: SignatureEntries.MountPair? = null,
    private val mountChecks: SignatureEntries.MountChecks? = null,
    private val views: MountViewProbe = MountViewProbe(),
    private val alternateLayouts: List<SignatureEntries.MountPair> = emptyList(),
) : Collector {

    override val id: CollectorId = CollectorId.C2_MOUNT

    override fun collect(input: ScanInput): CollectorResult {
        val mounts = collectMounts(mountChecks.takeUnless { input.tier == ScanTier.L1 })
        val matcher = caMatcher ?: return mounts
        val cas = try {
            scanSystemCas(caStore(), matcher)
        } catch (_: Exception) {
            // A restricted trust store must not discard the independent mount observations.
            SystemCaScan(emptyList(), complete = false)
        }
        val status = when {
            mounts.status == CollectorResult.Status.OK && cas.complete -> CollectorResult.Status.OK
            mounts.status == CollectorResult.Status.BLOCKED && !cas.complete && cas.findings.isEmpty() ->
                CollectorResult.Status.BLOCKED
            else -> CollectorResult.Status.DEGRADED
        }
        return mounts.copy(
            status = status,
            findings = mounts.findings + cas.findings,
            meta = mounts.meta + ("systemCa" to if (cas.complete) "complete" else "incomplete"),
        )
    }

    private fun collectMounts(checks: SignatureEntries.MountChecks?): CollectorResult = try {
        val lines = readMountView(mountInfoReader)?.takeIf { it.isNotEmpty() || checks == null }
        val entries = MountInfoParser.parse(lines.orEmpty())
        // A skipped row could hide a stacked mount. Keep independent observations.
        val completeSnapshot = !lines.isNullOrEmpty() && entries.size == lines.size
        val stDevs = if (lines == null) emptyMap() else stDevPaths.mapNotNull { p -> statSampler(p)?.let { p to it } }.toMap()
        val baseline = if (lines == null) null else baselineLookup(deviceModel())
        val effectiveAnalyzer = baseline?.let {
            MountAnalyzer(baselineMountCount = it.mountCountMin, expectedStDev = it.stDev)
        } ?: analyzer
        val etcCheck = if (completeSnapshot) systemEtcStatfs(entries) else "unavailable"
        val rootMeta = mutableMapOf<String, String>()
        val findings = effectiveAnalyzer.analyze(
            entries, stDevs, pathEntries, overlaySources, completeSnapshot = completeSnapshot,
        ) { index, finding ->
            rootMeta["root.$index"] = finding.ruleId
        }.mapTo(mutableListOf()) {
            if (it.raw["mountPoint"] == SYSTEM_ETC && it.raw["fstype"] == "overlay") {
                it.copy(raw = it.raw + ("statfs" to etcCheck))
            } else it
        }

        fun trace(finding: Finding) {
            rootMeta["root.${findings.size}"] = finding.ruleId
            findings.add(finding)
        }
        val selected = mountPair?.selectLayout(entries, completeSnapshot, alternateLayouts)
        if (selected != null) trace(selected)
        val source = checks?.overlaySource
        val provider = source?.let(overlaySources::get)?.takeIf { it.isNotBlank() }
        val stats by lazy { views.statistics() }
        if (checks?.devpts == true && mountPair != null &&
            views.nativeShape(mountPair, ::filesystemType)
        ) {
            rootMeta["devptsShape"] = "match"
            if (views.matches(stats, mountPair.source, mountPair.parentPoint, mountPair.parentType) &&
                views.matches(stats, mountPair.source, mountPair.childPoint, mountPair.childType)
            ) rootMeta["nativeStats"] = "match"
            if (selected == null && (lines == null || completeSnapshot) &&
                entries.none { it.mountPoint == mountPair.parentPoint || it.mountPoint == mountPair.childPoint }
            ) {
                trace(Finding(
                    "mount.devpts_shape", id, Confidence.C, Finding.Category.ROOT_USERSPACE, null,
                    "A separate terminal filesystem is present under the debug ramdisk.",
                    mapOf("evidence" to "separate_devpts"),
                ))
            }
        }
        if (source != null && provider != null && completeSnapshot && entries.isNotEmpty() &&
            views.matches(stats, source, SYSTEM_ETC, "overlay")
        ) {
            val declared = entries.any { it.mountPoint == SYSTEM_ETC }
            val verified = if (declared) etcCheck == "match" else filesystemType(SYSTEM_ETC) == OVERLAY_MAGIC
            if (verified && views.overlayView(entries, source) { lines == mountInfoReader() }) {
                rootMeta["overlayView"] = "match"
                if (!declared) trace(Finding(
                    "mount.overlay_view", id, Confidence.C, Finding.Category.ROOT_USERSPACE, provider,
                    "Mount statistics and open files identify a system overlay.",
                    mapOf("source" to source, "mountPoint" to SYSTEM_ETC, "fstype" to "overlay"),
                ))
            }
        }

        // Compare filesystem types against mount declarations.
        val tmpfsCount = entries.count { it.fstype == "tmpfs" }
        val partitions = if (completeSnapshot) visiblePartitions(entries) else emptyList()
        for (e in partitions) {
            val expectedMagic = FSTYPE_MAGIC[e.fstype] ?: continue
            val actual = filesystemType(e.mountPoint) ?: continue
            if (actual != expectedMagic) {
                findings.add(
                    Finding(
                        ruleId = "mount.fstype_cross.${e.mountPoint.hashCode().toUInt()}",
                        collector = id,
                        confidence = Confidence.B, // Keep this signal weak because userspace observations vary.
                        category = Finding.Category.ROOT_KERNEL,
                        framework = null,
                        detail = "statfs cross-mismatch: ${e.mountPoint} mountinfo=${e.fstype} but statfs f_type=0x${actual.toString(16)}",
                        raw = mapOf("mountPoint" to e.mountPoint, "claimed" to e.fstype, "f_type" to actual.toString()),
                    ),
                )
            }
        }

        // Filesystem registration may be visible independently of mounts.
        if (lines != null) findings += checkRegisteredFilesystems()
        CollectorResult(
            collector = id,
            status = when {
                completeSnapshot -> CollectorResult.Status.OK
                entries.isNotEmpty() || findings.isNotEmpty() -> CollectorResult.Status.DEGRADED
                else -> CollectorResult.Status.BLOCKED
            },
            findings = findings,
            meta = mapOf(
                "mounts" to entries.size.toString(),
                "tmpfs" to tmpfsCount.toString(),
                "systemEtcStatfs" to etcCheck,
                "stdev" to stDevs.entries.joinToString(",") { "${it.key}=${it.value}" },
            ) + rootMeta,
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    // Corroborate the local mount without feeding the partition-level susfs rule.
    private fun systemEtcStatfs(entries: List<MountEntry>): String {
        val entry = entries.singleOrNull { it.mountPoint == SYSTEM_ETC } ?: return "unavailable"
        val expected = FSTYPE_MAGIC[entry.fstype] ?: return "unavailable"
        val actual = filesystemType(SYSTEM_ETC) ?: return "unavailable"
        return if (actual == expected) "match" else "mismatch"
    }

    private fun filesystemType(path: String): Long? = try {
        val result = statfsSampler(path)
        if (result.size == 5 && result[0] == 0L && result[1] == 0L) result[2] else null
    } catch (_: LinkageError) {
        null
    } catch (_: RuntimeException) {
        null
    }

    /** Compare the final field with an exact filesystem name. */
    private fun checkRegisteredFilesystems(): List<Finding> {
        if (fsEntries.isEmpty()) return emptyList()
        val lines = runCatching { filesystemsReader() }.getOrNull() ?: return emptyList()
        val registered = lines.mapNotNull { it.substringAfterLast('\t').trim().ifEmpty { null } }.toSet()
        return fsEntries.filter { it.fsName in registered }.map { entry ->
            Finding(
                ruleId = entry.id,
                collector = id,
                confidence = entry.confidence,
                category = entry.category,
                framework = entry.framework,
                detail = "Kernel-registered filesystem type present: ${entry.fsName} (/proc/filesystems)",
                raw = mapOf("fsName" to entry.fsName),
            )
        }
    }
}

internal const val SYSTEM_ETC = "/system/etc"

/** Sample filesystem type codes from Linux magic.h. */
private val FS_CROSS_SAMPLE_POINTS = setOf("/", "/data", "/system", "/vendor", "/product")

/**
 * MFP-FR-001. All sampled partitions are immediate children of / in the path tree.
 * A stack is a chain of mount IDs at one path. Only the top root can expose children.
 * Require every row at the target to be accounted for, including any hidden branches.
 */
internal fun visiblePartitions(entries: List<MountEntry>): List<MountEntry> {
    val ids = entries.groupingBy { it.mountId }.eachCount()
    val points = entries.filter { it.mountPoint in FS_CROSS_SAMPLE_POINTS }.groupBy { it.mountPoint }
    val roots = points["/"] ?: return emptyList()
    val base = roots.singleOrNull { it.parentId == it.mountId || it.parentId !in ids }
        ?: return emptyList()
    if (base.parentId < 0) return emptyList()

    fun unique(row: MountEntry) = row.mountId > 0 && ids[row.mountId] == 1
    if (!unique(base)) return emptyList()
    val rootChildren = roots.filterNot { it === base }.associateBy { it.parentId }
    var root = base
    repeat(roots.size - 1) {
        root = rootChildren[root.mountId]?.takeIf(::unique) ?: return emptyList()
    }
    val rootIds = roots.mapTo(mutableSetOf()) { it.mountId }

    fun visibleChild(rows: List<MountEntry>): MountEntry? {
        if (!rows.all(::unique)) return null
        val children = rows.groupBy { it.parentId }
        // Count reachable rows. Missing parents, self-links and detached cycles leave a gap.
        val queue = java.util.ArrayDeque<MountEntry>()
        rows.filterTo(queue) { it.parentId in rootIds }
        var reachable = 0
        while (queue.isNotEmpty()) {
            reachable++
            children[queue.removeFirst().mountId]?.let(queue::addAll)
        }
        if (reachable != rows.size) return null
        var top = children[root.mountId]?.singleOrNull() ?: return null
        while (true) {
            val next = children[top.mountId] ?: return top
            top = next.singleOrNull() ?: return null
        }
    }

    val visible = mutableSetOf(root.mountId)
    for ((point, rows) in points) {
        if (point != "/") visibleChild(rows)?.let { visible.add(it.mountId) }
    }
    // Preserve the original order of independent findings and their report indices.
    return entries.filter { it.mountId in visible }
}

private val FSTYPE_MAGIC = mapOf(
    "ext4" to 0xEF53L,
    "f2fs" to 0xF2F52010L,
    "erofs" to 0xE0F5E1E2L,
    "tmpfs" to TMPFS_MAGIC,
    "overlay" to OVERLAY_MAGIC,
    "vfat" to 0x4D44L,
    "fuse" to 0x65735546L,
)
