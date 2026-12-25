package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.SignatureEntries

/**
 * Host-testable parser for Linux mount information.
 */
data class MountEntry(
    val mountId: Long,
    val parentId: Long,
    val dev: Long,
    val root: String,
    val mountPoint: String,
    val mountOpts: List<String>,
    val fstype: String,
    val source: String,
    val superOpts: List<String>,
)

object MountInfoParser {

    /** Skip malformed rows. */
    fun parse(lines: List<String>): List<MountEntry> = lines.mapNotNull { parseLine(it) }

    fun parseLine(line: String): MountEntry? {
        // The separator divides optional mount fields from filesystem data.
        val dash = line.lastIndexOf(" - ")
        if (dash < 0) return null
        val head = line.substring(0, dash).trim()
        val tail = line.substring(dash + 3).trim()
        val headFields = head.split(Regex("\\s+"))
        if (headFields.size < 6) return null
        val tailFields = tail.split(Regex("\\s+"), limit = 3)
        if (tailFields.size < 3) return null
        val ids = headFields[0].toLongOrNull() ?: return null
        val pid = headFields[1].toLongOrNull() ?: return null
        val devParts = headFields[2].split(":")
        if (devParts.size != 2) return null
        val devMajor = devParts[0].toLongOrNull() ?: return null
        val devMinor = devParts[1].toLongOrNull() ?: return null
        if (devMajor !in 0..4095L || devMinor !in 0..1048575L) return null
        return MountEntry(
            mountId = ids,
            parentId = pid,
            dev = devMajor shl 20 or devMinor,
            root = headFields[3],
            mountPoint = unescape(headFields[4]),
            mountOpts = headFields[5].split(","),
            fstype = tailFields[0],
            source = unescape(tailFields[1]),
            superOpts = if (tailFields[0] == "overlay" && '\\' in tailFields[2]) {
                tailFields[2].split(optionSeparator)
            } else tailFields[2].split(","),
        )
    }

    /** Decode the octal escapes used in mount paths. */
    private fun unescape(s: String): String = s
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\134", "\\")
}

private val MODULE_DIRECTORY = Regex("/data/adb/modules/[A-Za-z0-9_][A-Za-z0-9._-]*")
private const val ART = "/apex/com.android.art"
private val ART_VERSION = Regex("""/apex/com\.android\.art@[0-9]+""")
private val ART_COMPILERS = listOf("dex2oat", "dex2oat32", "dex2oat64")
    .associateBy { "$ART/bin/$it" }

private fun MountEntry.compilerModule(): String? {
    val binary = ART_COMPILERS[mountPoint] ?: return null
    val suffix = "/bin/$binary"
    if (!root.endsWith(suffix)) return null
    val directory = root.removeSuffix(suffix)
    val path = if (directory.startsWith("/adb/modules/")) "/data$directory" else directory
    return path.takeIf(MODULE_DIRECTORY::matches)
}

private fun MountEntry.sameFilesystem(other: MountEntry) =
    dev == other.dev && fstype == other.fstype && source == other.source

/** ROOT-FR-012. Compare identities inside one namespace, never device numbers across scans. */
private fun verifiedCompilers(entries: List<MountEntry>): Set<Long> {
    if (entries.none { it.mountPoint in ART_COMPILERS }) return emptySet()
    val root = entries.singleOrNull { it.mountPoint == "/" } ?: return emptySet()
    val apex = entries.singleOrNull { it.mountPoint == "/apex" } ?: return emptySet()
    val active = entries.singleOrNull { it.mountPoint == ART } ?: return emptySet()
    val version = entries.singleOrNull { ART_VERSION.matches(it.mountPoint) } ?: return emptySet()
    val data = entries.singleOrNull { it.mountPoint == "/data" } ?: return emptySet()
    val ids = HashSet<Long>()
    if (entries.any { it.mountId <= 0 || !ids.add(it.mountId) }) return emptySet()
    // The visible root may be self-parented or have a parent outside this view.
    // Pin every other edge to its unique ancestor, including the /data source.
    if (root.parentId < 0 || (root.parentId != root.mountId && root.parentId in ids) ||
        apex.parentId != root.mountId || data.parentId != root.mountId ||
        active.parentId != apex.mountId || version.parentId != apex.mountId
    ) return emptySet()
    if (active.root != "/" || version.root != "/" || data.root != "/" ||
        !active.sameFilesystem(version) || active.dev == data.dev ||
        "ro" !in active.mountOpts || "rw" in active.mountOpts ||
        "ro" !in version.mountOpts || "rw" in version.mountOpts ||
        entries.any { it.mountPoint == "$ART/bin" || it.mountPoint == "${version.mountPoint}/bin" }
    ) return emptySet()

    return ART_COMPILERS.mapNotNullTo(mutableSetOf()) { (target, binary) ->
        val child = entries.singleOrNull { it.mountPoint == target } ?: return@mapNotNullTo null
        if (child.parentId != active.mountId || !child.sameFilesystem(data) ||
            !child.root.startsWith("/adb/modules/") || child.compilerModule() == null ||
            entries.any { it.mountPoint == "${version.mountPoint}/bin/$binary" }
        ) return@mapNotNullTo null
        child.mountId
    }
}

/** Match only verified read-only vendor layouts. Extra layers or options retain normal scoring. */
private fun MountEntry.isStockSystemOverlay(): Boolean {
    if (source != "overlay" || root != "/" || mountOpts != listOf("ro", "relatime")) return false
    val layers = when (mountPoint) {
        "/system/app", "/system/priv-app", "/system/etc/permissions" ->
            "/mnt/vendor/mi_ext$mountPoint/:/product/pangu$mountPoint/:$mountPoint"
        "/system/framework" -> "/product/pangu$mountPoint/:$mountPoint"
        "/system/etc/sysconfig" -> "/mnt/vendor/mi_ext$mountPoint/:$mountPoint"
        "/system_ext/etc/permissions" -> "/mnt/vendor/mi_ext$mountPoint:$mountPoint"
        else -> return false
    }
    return superOpts == listOf("ro", "seclabel", "lowerdir=$layers")
}

// Split before interpreting escapes. A mountinfo-encoded backslash before a delimiter
// is ambiguous, so never promote the following text to a separate option or layer.
private val optionSeparator = Regex("""(?<!\\)(?<!\\134),""")
private val layerSeparator = Regex("""(?<!\\)(?<!\\134):""")
private val literalEscape = Regex("""\\(?:040|054|072|[:,])""")
private const val PATH_MAX = 4096

private fun canonicalLayer(path: String): Boolean {
    if (!path.startsWith('/') || path.length >= PATH_MAX || path.any { it <= ' ' }) return false
    if (path.length >= PATH_MAX / 3 && path.toByteArray().size >= PATH_MAX) return false
    // Recognized escaped literals cannot introduce a slash, dot or module prefix.
    val normalized = if ('\\' in path) literalEscape.replace(path, "_") else path
    if (normalized.any { it == '\\' || it == ':' || it == ',' }) return false
    return normalized == "/" || normalized.drop(1).split('/').none { it.isEmpty() || it == "." || it == ".." }
}

private enum class ModuleEvidence { NONE, BACKING, WRITABLE }

/** MFP-FR-002. Grade each key independently. ROOT still requires strict writable options. */
private fun MountEntry.moduleEvidence(): ModuleEvidence {
    var backing = false
    var writable = false
    var strict = true
    for (key in listOf("lowerdir", "upperdir", "workdir")) {
        val options = superOpts.filter { it.substringBefore('=') == key }
        if (options.isEmpty()) continue
        val value = options.singleOrNull()?.substringAfter('=', "").orEmpty()
        val lower = key == "lowerdir"
        val paths = if (lower) value.split(layerSeparator) else listOf(value)
        val valid = paths.all(::canonicalLayer)
        if (!lower && (!valid || value == "/" || '\\' in value)) strict = false
        if (valid && paths.any { it == "/data/adb" || it.startsWith("/data/adb/") }) {
            backing = true
            if (!lower) writable = true
        }
    }
    return when {
        writable && strict -> ModuleEvidence.WRITABLE
        backing -> ModuleEvidence.BACKING
        else -> ModuleEvidence.NONE
    }
}

/** APR-FR-002. Pure selection on the complete parsed table. No metadata reads for alternates. */
fun SignatureEntries.MountPair.selectLayout(
    entries: List<MountEntry>,
    complete: Boolean,
    alternates: List<SignatureEntries.MountPair> = emptyList(),
): Finding? {
    if (!complete) return null
    return findIn(entries) ?: alternates.singleOrNull()?.findIn(entries)
}

/** ROOT-FR-010. A mount and its direct child are one observation in one namespace. */
private fun SignatureEntries.MountPair.findIn(entries: List<MountEntry>): Finding? {
    val parent = entries.singleOrNull { it.mountPoint == parentPoint } ?: return null
    val child = entries.singleOrNull { it.mountPoint == childPoint } ?: return null
    if (parent.source != source || child.source != source ||
        parent.fstype != parentType || child.fstype != childType ||
        parent.root != "/" || child.root != "/" ||
        parent.mountId <= 0 || child.mountId <= 0 || parent.parentId <= 0 ||
        parent.mountId == child.mountId || child.parentId != parent.mountId ||
        parent.parentId == parent.mountId || parent.parentId == child.mountId ||
        entries.count { it.mountId == parent.mountId } != 1 ||
        entries.count { it.mountId == child.mountId } != 1
    ) return null
    return Finding(
        ruleId = "mount.native_pair",
        collector = CollectorId.C2_MOUNT,
        confidence = Confidence.C,
        category = Finding.Category.ROOT_USERSPACE,
        framework = framework,
        detail = "$source mounts $parentType at $parentPoint and $childType at $childPoint",
        raw = mapOf("source" to source, "mountPoint" to parentPoint, "fstype" to parentType),
    )
}

/** Check mount patterns and compare device numbers with model baselines. */
class MountAnalyzer(
    private val baselineMountCount: Int? = null,
    private val expectedStDev: Map<String, Long> = emptyMap(),
) {

    fun analyze(
        entries: List<MountEntry>,
        stDevSamples: Map<String, Long> = emptyMap(),
        pathEntries: List<SignatureEntries.PathEntry> = emptyList(),
        overlaySources: Map<String, String> = emptyMap(),
        completeSnapshot: Boolean = true,
        onRootMount: (Int, Finding) -> Unit = { _, _ -> },
    ): List<Finding> = buildList {
        val verified = if (completeSnapshot) verifiedCompilers(entries) else emptySet()
        val reportedModules = mutableSetOf<String>()
        var anonymousReported = false
        // Prefer a corroborated ABI when two targets belong to the same registered module.
        val compilers = entries.filter { it.mountPoint in ART_COMPILERS }
        for (entry in compilers.sortedByDescending { it.mountId in verified }) {
            val path = entry.compilerModule() ?: continue
            val signature = pathEntries.firstOrNull { it.path == path && it.framework != null }
            val corroborated = entry.mountId in verified
            if (signature != null) {
                if (!reportedModules.add(path)) continue
                add(Finding(
                    ruleId = "mount.art_compiler.${signature.framework}",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = signature.category,
                    framework = signature.framework,
                    detail = "ART compiler mounted from the ${signature.framework} module at ${entry.mountPoint}. App injection is unconfirmed.",
                    raw = mapOf("mountPoint" to entry.mountPoint, "pathSignature" to signature.id, "evidence" to "module_art_compiler"),
                ))
            } else {
                if (!corroborated || anonymousReported) continue
                anonymousReported = true
                add(Finding(
                    ruleId = "mount.art_data_override",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = null,
                    detail = "An ART compiler is mounted from a module on the data partition.",
                    raw = mapOf("mountPoint" to entry.mountPoint, "evidence" to "art_data_override"),
                ))
            }
            if (corroborated) onRootMount(lastIndex, last())
        }

        // A directory override alone does not identify the CA issuer or prove traffic interception.
        val caMount = entries.firstOrNull { it.fstype == "tmpfs" && it.mountPoint == CONSCRYPT_CA }
            ?: entries.firstOrNull { it.fstype == "tmpfs" && it.mountPoint == PARTITION_CA }
        if (caMount != null) {
            val evidence = mapOf("mountPoint" to caMount.mountPoint, "fstype" to caMount.fstype)
            add(
                Finding(
                    ruleId = "mount.system_ca_tmpfs",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.NETWORK_MITM,
                    framework = null,
                    detail = "System CA directory mounted on tmpfs at ${caMount.mountPoint}",
                    raw = evidence,
                ),
            )
        }

        // Stock vendor partitions may legitimately use overlayfs. Inspect the backing directories.
        entries.filter { it.fstype == "overlay" }.forEach { e ->
            val provider = overlaySources[e.source]?.takeIf { it.isNotBlank() }
            // Preserve previously reported lookalikes even on OEM partitions, at C only.
            val trace = e.superOpts.any { it.contains("/data/adb") }
            val oemStock = provider == null && !trace && (
                e.mountPoint == "/product" || e.mountPoint.startsWith("/product/") ||
                    e.mountPoint == "/oem" || e.mountPoint.startsWith("/oem/") ||
                    e.isStockSystemOverlay()
                )
            if (oemStock) return@forEach
            val module = if (trace) e.moduleEvidence() else ModuleEvidence.NONE
            val moduleOverlay = module != ModuleEvidence.NONE
            val evidence = buildMap {
                put("fstype", e.fstype)
                put("mountPoint", e.mountPoint)
                if (moduleOverlay) put("upperdir", "data_adb")
                if (provider != null) put("source", e.source)
            }
            add(Finding(
                ruleId = "mount.overlay.${e.mountPoint.hashCode().toUInt()}",
                collector = CollectorId.C2_MOUNT,
                confidence = if (moduleOverlay) Confidence.B else Confidence.C,
                category = Finding.Category.ROOT_USERSPACE,
                // A shared module directory does not identify the mount host.
                framework = provider ?: "magisk".takeIf { e.hasMagiskSource() },
                detail = buildString {
                    append("Overlay mount at ${e.mountPoint}")
                    if (provider != null) append(" with source ${e.source}")
                    if (moduleOverlay) append(" backed by /data/adb")
                },
                raw = evidence,
            ))
            if (provider != null || module == ModuleEvidence.WRITABLE) onRootMount(lastIndex, last())
        }

        // Residual mount paths provide weak evidence.
        entries.filter { it.hasMagiskSource() }.forEach { e ->
            add(
                Finding(
                    ruleId = "mount.source_magisk",
                    collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = "magisk",
                    detail = "Mount source ${e.source} at ${e.mountPoint}",
                    raw = mapOf("source" to e.source, "mountPoint" to e.mountPoint),
                ),
            )
        }

        // Check the specific subpath rather than the entire ramdisk.
        entries.filter { it.mountPoint.startsWith("/debug_ramdisk/.magisk") }.forEach { e ->
            add(
                Finding(
                    ruleId = "mount.debug_ramdisk",
                    collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = "magisk",
                    detail = "/debug_ramdisk mount: ${e.mountPoint} (${e.fstype})",
                    raw = mapOf("mountPoint" to e.mountPoint, "fstype" to e.fstype),
                ),
            )
        }

        // Skipped rows invalidate the count, not independent observations on valid rows.
        baselineMountCount?.takeIf { completeSnapshot && entries.isNotEmpty() }?.let { base ->
            if (entries.size < base) {
                add(
                    Finding(
                        ruleId = "mount.too_clean",
                        collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                        confidence = Confidence.B,
                        category = Finding.Category.ANTI_DETECT_PRESENT,
                        framework = null,
                        detail = "Mount count ${entries.size} significantly below same-model baseline $base (hiding-stack suspicion)",
                        raw = mapOf("count" to entries.size.toString(), "baseline" to base.toString()),
                    ),
                )
            }
        }

        // Compare sampled device numbers.
        expectedStDev.forEach { (path, expected) ->
            val actual = stDevSamples[path]
            if (actual != null && actual != expected) {
                add(
                    Finding(
                        ruleId = "mount.stdev_deviation.$path",
                        collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                        // Keep tmpfs differences weak because device numbers can change across
                        // boots.
                        confidence = Confidence.C,
                        category = Finding.Category.ROOT_USERSPACE,
                        framework = null,
                        detail = "st_dev($path)=$actual deviates from baseline $expected (early-boot tmpfs device-number trace)",
                        raw = mapOf("path" to path, "actual" to actual.toString(), "expected" to expected.toString()),
                    ),
                )
            }
        }
    }

    // A module's directory name can contain the name of an unrelated mount provider.
    private fun MountEntry.hasMagiskSource() = source.equals("magisk", ignoreCase = true)

}

/** Bundled path signatures. */
internal fun defaultPathEntries(): List<SignatureEntries.PathEntry> = listOf(
    // Magisk ramdisk entries.
    SignatureEntries.PathEntry("path.debug_ramdisk.magisk", "/debug_ramdisk/.magisk/socket", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    SignatureEntries.PathEntry("path.debug_ramdisk.socket", "/debug_ramdisk/socket", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    // Zygisk sockets.
    SignatureEntries.PathEntry("path.zygisk.monitor", "/debug_ramdisk/zygisk/monitor.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.zygisk.zygisk", "/debug_ramdisk/zygisk/zygisk.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.zygisk.dev_cp64", "/dev/zygisk/cp64.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.zygisk.dev_cp32", "/dev/zygisk/cp32.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.rezygisk.dir", "/data/adb/rezygisk", "rezygisk", Confidence.C, Finding.Category.ZYGISK),
    // Kernel root manager daemons.
    SignatureEntries.PathEntry("path.ksu.modules", "/data/adb/ksu", "ksu", Confidence.C, Finding.Category.ROOT_KERNEL),
    SignatureEntries.PathEntry("path.apatch.ap", "/data/adb/ap", "apatch", Confidence.C, Finding.Category.ROOT_KERNEL),
    // Legacy Riru entries.
    SignatureEntries.PathEntry("path.riru.dir", "/data/adb/riru", null, Confidence.C, Finding.Category.HOOK),
)

/** Registered filesystem signatures. */
internal fun defaultFsEntries(): List<SignatureEntries.FilesystemEntry> = listOf(
    // Registration may be absent on some configurations.
    SignatureEntries.FilesystemEntry("fs.susfs", "susfs", "susfs", Confidence.B, Finding.Category.ROOT_KERNEL),
)
