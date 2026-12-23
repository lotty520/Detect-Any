package com.detectany.identity

/** Debug-only projection of the same source review consumed by C6. */

fun SourceReview.project(): Map<String, String> = mapOf(
    "cs.version" to "1", "cs.rules" to rules.toString(), "cs.signal" to signal.name,
    "cs.origin" to origin.name, "cs.anchor" to anchor.toString(), "cs.mapped" to mapped.toString(),
    "cs.paired" to paired.toString(), "cs.engines" to engines.toString(),
    "cs.bridges" to bridges.toString(), "cs.support" to support.toString(),
    "cs.gaps" to gaps.joinToString(","), "cs.rootGaps" to engineRootGaps.toString(),
    "cs.unresolved" to unresolved.name,
)

/** Decode a complete, internally consistent allowlist, without passing through arbitrary metadata. */
fun sourceRows(meta: Map<String, String>, gapCount: Int): Map<String, String>? {
    if (meta.keys.count { it.startsWith("cs.") } != 13 || meta["cs.version"] != "1" || meta["cs.rules"] != "1") return null
    fun count(value: String?): Int? = value?.takeIf { it.length in 1..4 }?.toIntOrNull()
        ?.takeIf { it in 0..1024 && it.toString() == value }
    val rootGaps = count(meta["cs.rootGaps"]) ?: return null
    val unresolved = UnresolvedKind.entries.singleOrNull { it.name == meta["cs.unresolved"] } ?: return null
    val engine = count(meta["cs.engines"]) ?: return null
    val bridge = count(meta["cs.bridges"]) ?: return null
    val support = count(meta["cs.support"]) ?: return null
    val origin = ModuleOrigin.entries.singleOrNull { it.name == meta["cs.origin"] } ?: return null
    val paired = meta["cs.paired"]?.toBooleanStrictOrNull() ?: return null
    val anchor = meta["cs.anchor"]?.toBooleanStrictOrNull() ?: return null
    val mapped = meta["cs.mapped"]?.toBooleanStrictOrNull() ?: return null
    val gaps = meta["cs.gaps"]?.takeIf { it.length <= 24 }?.split(',')?.map { count(it) ?: return null } ?: return null
    if (gapCount !in 0..1024 || gaps.size != 5 || gaps.sum() != gapCount ||
        rootGaps > gapCount || (engine == 0 && rootGaps != 0) ||
        (gaps[4] == 0) != (unresolved == UnresolvedKind.NONE) ||
        origin in listOf(ModuleOrigin.DISTINCT, ModuleOrigin.SAME) && rootGaps < gaps[0] ||
        engine + bridge + support > 1024 || (engine == 0) != (origin == ModuleOrigin.NONE) ||
        !anchor && origin in listOf(ModuleOrigin.DISTINCT, ModuleOrigin.SAME) ||
        paired && (engine == 0 || bridge == 0) || mapped && engine == 0 ||
        engine == 0 && gaps[0] != 0 || bridge == 0 && gaps[1] != 0 || support == 0 && gaps[2] != 0 ||
        moduleSignal(origin, paired).name != meta["cs.signal"]) return null
    return linkedMapOf(
        "Code source" to moduleSignal(origin, paired).name,
        "Engine origin" to origin.name,
        "SDK anchored" to anchor.toString(),
        "Engine root mapped" to mapped.toString(),
        "Bridge on engine root" to paired.toString(),
        "Engine / bridge / shared" to "$engine / $bridge / $support",
        "Mapping gaps" to gapCount.toString(), "Gaps on engine root" to rootGaps.toString(),
        "Engine / bridge gaps" to gaps.take(2).joinToString(" / "),
        "Shared / other / unknown" to gaps.drop(2).joinToString(" / "),
        "Unresolved entry" to unresolved.name,
        "Source protocol / rules" to "1 / 1",
    )
}
