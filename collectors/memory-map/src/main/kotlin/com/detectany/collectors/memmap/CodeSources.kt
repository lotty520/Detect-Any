package com.detectany.collectors.memmap

import com.detectany.core.model.Finding
import com.detectany.data.signature.hostingTemplate
import com.detectany.identity.*

/** RI-FR-012. A missing installation or unreadable source cannot invalidate other C6 findings. */
internal fun reviewSources(
    installation: () -> Pair<String?, Array<String>?>,
    maps: List<MapEntry>, linked: List<String>, findings: List<Finding>,
): SourceReview? {
    val (base, splits) = try {
        installation()
    } catch (_: RuntimeException) {
        return null
    } catch (_: LinkageError) {
        return null
    }
    val facts = sourceFacts(base, splits, maps, linked, findings) ?: return null
    return interpretSources(facts, hostingTemplate)
}

private fun clean(path: String): Boolean = path.length in 1..4096 && path.startsWith('/') &&
    !path.contains("//") && !path.contains("/../") && !path.contains("/./") && path.none { it.isISOControl() }

/** Complete installation directory, not a package-name substring. */
internal fun installRoot(path: String): String? {
    if (!path.startsWith("/data/app/") || !clean(path)) return null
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

internal fun sourceFacts(
    base: String?, splits: Array<String>?, maps: List<MapEntry>, linked: List<String>, findings: List<Finding>,
): SourceFacts? {
    if (linked.size !in 1..1024 || maps.size !in 1..16384 || (splits?.size ?: 0) > 64) return null
    val roots = mutableMapOf<String, Int>()
    fun ref(root: String) = roots.getOrPut(root) { roots.size + 1 }
    val home = base?.takeIf { it.endsWith("/base.apk") }?.let(::installRoot)
    val target = home?.takeIf { splits.orEmpty().all { s -> installRoot(s) == home } }?.let(::ref)
    val missing = mutableMapOf<Pair<String, Long>, Int>()
    var total = 0
    for (f in findings) {
        if (f.ruleId != "mem.hidden_mapping") continue
        val name = f.raw["name"] ?: return null
        val address = f.raw["bias"]?.toLongOrNull() ?: return null
        val key = name to address
        missing[key] = (missing[key] ?: 0) + 1
        total++
    }
    val modules = linked.map { row ->
        if (row.length > 640) return null
        val path = row.substringBefore('\t')
        val address = row.substringAfter('\t', "").toLongOrNull() ?: return null
        val key = path to address
        val count = missing[key] ?: 0
        if (count > 0) missing[key] = count - 1
        val name = path.substringAfterLast('/').takeIf {
            it.length in 4..255 && it.endsWith(".so") && it.none { c -> c.isISOControl() || c == '\\' } &&
                ('/' !in path || clean(path))
        }
        val kind = when {
            name != null -> UnresolvedKind.NONE
            path.endsWith(".apk") -> UnresolvedKind.ARCHIVE
            path.startsWith("[") || path.startsWith("/memfd:") -> UnresolvedKind.ANONYMOUS
            path.isBlank() || path.length > 4096 || path.any { it.isISOControl() } -> UnresolvedKind.INVALID
            else -> UnresolvedKind.NON_LIBRARY
        }
        LinkedModule(name, installRoot(path)?.let(::ref), count > 0, kind)
    }
    if (roots.size > 1024 || missing.values.any { it != 0 }) return null
    val seen = mutableSetOf<Int>()
    val paths = mutableSetOf<String>()
    for (m in maps) {
        val path = m.path ?: continue
        if (path.length > 4096 || !path.startsWith("/data/app/") || !paths.add(path)) continue
        if (paths.size > 1024) return null
        val root = installRoot(path) ?: continue
        roots[root]?.let(seen::add)
    }
    return SourceFacts(target, modules, seen, total)
}
