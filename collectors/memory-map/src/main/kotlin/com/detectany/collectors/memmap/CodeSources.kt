package com.detectany.collectors.memmap

import com.detectany.core.model.Finding
import com.detectany.core.nativeplatform.views.installationRows
import com.detectany.data.signature.hostingTemplate
import com.detectany.identity.*

/** RI-FR-012. A missing installation or unreadable source cannot invalidate other C6 findings. */
internal fun reviewSources(
    installation: () -> Pair<String?, Array<String>?>,
    maps: List<MapEntry>, linked: List<String>, findings: List<Finding>,
    capture: MemoryCapture? = null,
): SourceReview? {
    val (base, splits) = try {
        installation()
    } catch (_: RuntimeException) {
        return null
    } catch (_: LinkageError) {
        return null
    }
    val facts = sourceFacts(base, splits, maps, linked, findings) ?: return null
    capture?.sources(facts)
    return interpretSources(facts, hostingTemplate)
}

internal fun installRoot(path: String) = com.detectany.core.nativeplatform.views.installRoot(path)

internal fun sourceFacts(
    base: String?, splits: Array<String>?, maps: List<MapEntry>, linked: List<String>, findings: List<Finding>,
): SourceFacts? {
    val rows = installationRows(base, splits, maps, linked) ?: return null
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
    val modules = rows.modules.map { row ->
        val path = row.path
        val key = path to row.address
        val count = missing[key] ?: 0
        if (count > 0) missing[key] = count - 1
        val name = row.name
        val kind = when {
            name != null -> UnresolvedKind.NONE
            path.endsWith(".apk") -> UnresolvedKind.ARCHIVE
            path.startsWith("[") || path.startsWith("/memfd:") -> UnresolvedKind.ANONYMOUS
            path.isBlank() || path.length > 4096 || path.any { it.isISOControl() } -> UnresolvedKind.INVALID
            else -> UnresolvedKind.NON_LIBRARY
        }
        LinkedModule(name, row.root, count > 0, kind)
    }
    if (missing.values.any { it != 0 }) return null
    return SourceFacts(rows.target, modules, rows.seen, total)
}
