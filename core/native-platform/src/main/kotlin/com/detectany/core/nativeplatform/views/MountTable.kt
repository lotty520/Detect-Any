package com.detectany.core.nativeplatform.views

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
    private val whitespace = Regex("\\s+")

    // Kernel rows normally use one ASCII space. Keep the regex semantics for other layouts.
    private fun fields(text: String, limit: Int): List<String> {
        if (text.any { it !in ' '..'~' } || "  " in text) return text.split(whitespace, limit = limit)
        return text.split(' ', limit = limit)
    }

    /** Skip malformed rows. */
    fun parse(lines: List<String>): List<MountEntry> = lines.mapNotNull { parseLine(it) }

    fun parseLine(line: String): MountEntry? {
        // The separator divides optional mount fields from filesystem data.
        val dash = line.lastIndexOf(" - ")
        if (dash < 0) return null
        val head = line.substring(0, dash).trim()
        val tail = line.substring(dash + 3).trim()
        // Ignore optional fields without materializing each one.
        val headFields = fields(head, 7)
        if (headFields.size < 6) return null
        val tailFields = fields(tail, 3)
        if (tailFields.size < 3) return null
        val ids = headFields[0].toLongOrNull() ?: return null
        val pid = headFields[1].toLongOrNull() ?: return null
        val devParts = headFields[2].split(':')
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
            mountOpts = headFields[5].split(','),
            fstype = tailFields[0],
            source = unescape(tailFields[1]),
            superOpts = if (tailFields[0] == "overlay" && '\\' in tailFields[2]) {
                tailFields[2].split(optionSeparator)
            } else tailFields[2].split(','),
        )
    }

    /** Decode the octal escapes used in mount paths. */
    private fun unescape(s: String): String = if ('\\' !in s) s else s
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\134", "\\")
}

val MODULE_DIRECTORY = Regex("/data/adb/modules/[A-Za-z0-9_][A-Za-z0-9._-]*")
private const val ART = "/apex/com.android.art"
private val ART_VERSION = Regex("""/apex/com\.android\.art@[0-9]+""")
private val ART_COMPILERS = listOf("dex2oat", "dex2oat32", "dex2oat64")
    .associateBy { "$ART/bin/$it" }

fun MountEntry.compilerModule(): String? {
    val binary = ART_COMPILERS[mountPoint] ?: return null
    val suffix = "/bin/$binary"
    if (!root.endsWith(suffix)) return null
    val directory = root.removeSuffix(suffix)
    val path = if (directory.startsWith("/adb/modules/")) "/data$directory" else directory
    return path.takeIf(MODULE_DIRECTORY::matches)
}

fun MountEntry.isCompilerTarget() = mountPoint in ART_COMPILERS

private fun MountEntry.sameFilesystem(other: MountEntry) =
    dev == other.dev && fstype == other.fstype && source == other.source

/** ROOT-FR-012. Compare identities inside one namespace, never device numbers across scans. */
fun verifiedCompilers(entries: List<MountEntry>): Set<Long> {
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
fun MountEntry.isStockSystemOverlay(): Boolean {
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

enum class ModuleEvidence { NONE, BACKING, WRITABLE }

/** MFP-FR-002. Grade each key independently. ROOT still requires strict writable options. */
fun MountEntry.moduleEvidence(): ModuleEvidence {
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

/** ROOT-FR-010. A mount and its direct child are one observation in one namespace. */
fun matchesMountPair(
    entries: List<MountEntry>, source: String, parentPoint: String, parentType: String, childPoint: String, childType: String,
): Boolean {
    val parent = entries.singleOrNull { it.mountPoint == parentPoint } ?: return false
    val child = entries.singleOrNull { it.mountPoint == childPoint } ?: return false
    if (parent.source != source || child.source != source ||
        parent.fstype != parentType || child.fstype != childType ||
        parent.root != "/" || child.root != "/" ||
        parent.mountId <= 0 || child.mountId <= 0 || parent.parentId <= 0 ||
        parent.mountId == child.mountId || child.parentId != parent.mountId ||
        parent.parentId == parent.mountId || parent.parentId == child.mountId ||
        entries.count { it.mountId == parent.mountId } != 1 ||
        entries.count { it.mountId == child.mountId } != 1
    ) return false
    return true
}

const val SYSTEM_ETC = "/system/etc"

/** Sample filesystem type codes from Linux magic.h. */
val FS_CROSS_SAMPLE_POINTS: Set<String> = java.util.Collections.unmodifiableSet(linkedSetOf("/", "/data", "/system", "/vendor", "/product"))

/**
 * MFP-FR-001. All sampled partitions are immediate children of / in the path tree.
 * A stack is a chain of mount IDs at one path. Only the top root can expose children.
 * Require every row at the target to be accounted for, including any hidden branches.
 */
fun visiblePartitions(entries: List<MountEntry>): List<MountEntry> {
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

fun filesystemMagic(type: String): Long? = FSTYPE_MAGIC[type]
