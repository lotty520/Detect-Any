package com.detectany.core.nativeplatform.views

import com.detectany.core.nativeplatform.ProbeJni

/** Parse memory mappings. */
data class MapEntry(val start: Long, val end: Long, val perms: String, val path: String?) {
    val executable: Boolean get() = perms.contains("x")
    val writable: Boolean get() = perms.contains("w")
}

object MapsParser {
    // Match da_maps::kFields. Offsets address the source bytes, never UTF-16 indices.
    private const val STRIDE = 5

    fun checked(lines: List<String>): List<MapEntry> {
        val maps = parse(lines)
        check(maps.isNotEmpty() && maps.size == lines.size && maps.all { it.start < it.end }) {
            "invalid maps snapshot"
        }
        return maps
    }

    /** C6 only. A failed fast path reuses the same snapshot, never a second proc read. */
    fun parseSnapshot(bytes: ByteArray): List<MapEntry> {
        val fields = try {
            ProbeJni.parseMaps(bytes)
        } catch (_: UnsatisfiedLinkError) {
            null
        }
        return decodeSnapshot(bytes, fields)
    }

    fun decodeSnapshot(bytes: ByteArray, fields: LongArray?): List<MapEntry> {
        if (fields == null) return checked(bytes.inputStream().bufferedReader().use { it.readLines() })
        check(fields.isNotEmpty() && fields.size % STRIDE == 0) { "invalid maps layout" }
        return List(fields.size / STRIDE) { i ->
            val offset = i * STRIDE
            val permissionsAt = fields[offset + 2].toInt()
            val start = fields[offset + 3].toInt()
            val size = fields[offset + 4].toInt()
            if (permissionsAt == -1) {
                return@List parse(listOf(String(bytes, start, size, Charsets.UTF_8))).single()
            }
            val perms = String(bytes, permissionsAt, 4, Charsets.US_ASCII)
            val path = if (size == 0) null else String(bytes, start, size, Charsets.UTF_8)
            MapEntry(fields[offset], fields[offset + 1], perms, path)
        }
    }

    fun parse(lines: List<String>): List<MapEntry> = lines.mapNotNull { line ->
        val addr = line.substringBefore(' ').trim()
        if (!addr.contains('-')) return@mapNotNull null
        val s = addr.substringBefore('-').toLongOrNull(16) ?: return@mapNotNull null
        val e = addr.substringAfter('-').toLongOrNull(16) ?: return@mapNotNull null
        val perms = line.split(Regex("\\s+")).getOrNull(1) ?: return@mapNotNull null
        val path = line.trim().split(Regex("\\s+")).lastOrNull { it.startsWith("/") }
        MapEntry(s, e, perms, path)
    }

    /** Index private dirty memory in KB by mapping start. */
    fun parseSmapsPrivateDirty(lines: List<String>): Map<Long, Long> {
        val out = mutableMapOf<Long, Long>()
        var current: Long? = null
        for (line in lines) {
            val addr = line.substringBefore(' ').trim()
            if (addr.contains('-')) {
                current = addr.substringBefore('-').toLongOrNull(16)
            } else if (line.startsWith("Private_Dirty:")) {
                val kb = line.split(Regex("\\s+")).getOrNull(1)?.toLongOrNull()
                val c = current
                if (c != null && kb != null) out[c] = kb
            }
        }
        return out
    }
}

fun cleanModulePath(path: String): Boolean = path.length in 1..4096 && path.startsWith('/') &&
    !path.contains("//") && !path.contains("/../") && !path.contains("/./") && path.none { it.isISOControl() }

/** Complete installation directory, not a package-name substring. */
fun installRoot(path: String): String? {
    if (!path.startsWith("/data/app/") || !cleanModulePath(path)) return null
    val rest = path.substringAfter("/data/app/")
    val parts = rest.split('/', limit = 7)
    val index = if (parts.first().startsWith("~~")) 2 else 1
    if (parts.size <= index) return null
    val file = parts[index]
    val apk = file == "base.apk" || file.startsWith("split_") && file.endsWith(".apk")
    val embedded = file == "base.apk!" || file.startsWith("split_") && file.endsWith(".apk!")
    val valid = when {
        apk -> parts.size == index + 1
        embedded -> parts.size == index + 4 && parts[index + 1] == "lib" && parts.last().endsWith(".so")
        file == "lib" -> parts.size == index + 3 && parts.last().endsWith(".so")
        else -> false
    }
    if (!valid) return null
    return "/data/app/" + parts.take(index).joinToString("/")
}

/** Process-local inputs to the source comparison. Never serialize a path or address. */
class ModuleRow(val path: String, val address: Long, val name: String?, val root: Int?)
class InstallationRows(val target: Int?, val modules: List<ModuleRow>, val seen: Set<Int>)

fun installationRows(
    base: String?, splits: Array<String>?, maps: List<MapEntry>, linked: List<String>,
): InstallationRows? {
    if (linked.size !in 1..1024 || maps.size !in 1..16384 || (splits?.size ?: 0) > 64) return null
    val roots = mutableMapOf<String, Int>()
    fun ref(root: String) = roots.getOrPut(root) { roots.size + 1 }
    val home = base?.takeIf { it.endsWith("/base.apk") }?.let(::installRoot)
    val target = home?.takeIf { splits.orEmpty().all { s -> installRoot(s) == home } }?.let(::ref)
    val modules = linked.map { row ->
        if (row.length > 640) return null
        val path = row.substringBefore('\t')
        val address = row.substringAfter('\t', "").toLongOrNull() ?: return null
        val name = path.substringAfterLast('/').takeIf {
            it.length in 4..255 && it.endsWith(".so") && it.none { c -> c.isISOControl() || c == '\\' } &&
                ('/' !in path || cleanModulePath(path))
        }
        ModuleRow(path, address, name, installRoot(path)?.let(::ref))
    }
    if (roots.size > 1024) return null
    val seen = mutableSetOf<Int>()
    val paths = mutableSetOf<String>()
    for (m in maps) {
        val path = m.path ?: continue
        if (path.length > 4096 || !path.startsWith("/data/app/") || !paths.add(path)) continue
        if (paths.size > 1024) return null
        val root = installRoot(path) ?: continue
        roots[root]?.let(seen::add)
    }
    return InstallationRows(target, modules, seen)
}
