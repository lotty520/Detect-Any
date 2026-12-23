package com.detectany.identity

import java.util.Collections

enum class ModuleOrigin { DISTINCT, SAME, UNRESOLVED, NONE }
enum class ModuleSignal { SUSPECTED_DROIDPLUGIN_HOST, DROIDPLUGIN_ENGINE, NO_ENGINE_OBSERVED }
enum class UnresolvedKind { NONE, ARCHIVE, ANONYMOUS, NON_LIBRARY, INVALID, MIXED }

/** Local references, never addresses or filesystem paths. */
class LinkedModule(val fileName: String?, val installation: Int?, val uncovered: Boolean,
                   val unresolved: UnresolvedKind = UnresolvedKind.NONE)

class SourceFacts(
    val target: Int?, modules: List<LinkedModule>, mapped: Set<Int>, val gapCount: Int,
    val bounded: Boolean = true, val version: Int = 1,
) {
    val modules: List<LinkedModule> = Collections.unmodifiableList(modules.toList())
    val mapped: Set<Int> = Collections.unmodifiableSet(mapped.toSet())
}

data class SourceReview(
    val signal: ModuleSignal, val origin: ModuleOrigin, val anchor: Boolean,
    val engines: Int, val bridges: Int, val support: Int, val paired: Boolean,
    val mapped: Boolean, val gaps: List<Int>, val rules: Int,
    val engineRootGaps: Int, val unresolved: UnresolvedKind,
) {
    val suspectedHosting: Boolean get() = signal == ModuleSignal.SUSPECTED_DROIDPLUGIN_HOST
}

fun moduleSignal(origin: ModuleOrigin, paired: Boolean) = when {
    paired && origin == ModuleOrigin.DISTINCT -> ModuleSignal.SUSPECTED_DROIDPLUGIN_HOST
    origin != ModuleOrigin.NONE -> ModuleSignal.DROIDPLUGIN_ENGINE
    else -> ModuleSignal.NO_ENGINE_OBSERVED
}

/** Only exact template file names contribute. The number of C6 findings is never a classifier. */
fun interpretSources(facts: SourceFacts, rules: ModuleRules): SourceReview? {
    if (facts.version != 1 || rules.version !in 1..9999 || !facts.bounded ||
        facts.modules.size !in 1..1024 || facts.gapCount !in 0..1024 || facts.mapped.size > 1024) return null
    if (facts.target?.let { it !in 1..1024 } == true || facts.mapped.any { it !in 1..1024 }) return null
    val unresolved = mutableSetOf<UnresolvedKind>()
    val grouped = ModuleFamily.entries.associateWith { mutableSetOf<Pair<Int?, String>>() }
    val gaps = IntArray(ModuleFamily.entries.size)
    val targets = mutableSetOf<Int?>()
    for (record in facts.modules) {
        val name = record.fileName
        val root = record.installation
        if (root != null && root !in 1..1024 || name != null && (name.length !in 1..255 ||
                name.any { it == '/' || it == '\\' || it.isISOControl() })) return null
        val family = if (name == null) ModuleFamily.UNKNOWN else rules.names[name] ?: ModuleFamily.OTHER
        if (record.uncovered) {
            gaps[family.ordinal]++
            if (name == null) unresolved.add(record.unresolved.takeUnless { it == UnresolvedKind.NONE } ?: UnresolvedKind.INVALID)
        }
        if (name != null) grouped.getValue(family).add(root to name)
        if (name == "libdetectany_native.so") targets.add(root)
    }
    if (gaps.sum() != facts.gapCount) return null
    val anchor = facts.target != null && targets.singleOrNull() == facts.target
    val engines = grouped.getValue(ModuleFamily.ENGINE)
    val bridges = grouped.getValue(ModuleFamily.BRIDGE)
    val engineRoot = engines.map { it.first }.distinct().singleOrNull()
    val origin = when {
        engines.isEmpty() -> ModuleOrigin.NONE
        !anchor || engineRoot == null -> ModuleOrigin.UNRESOLVED
        engineRoot == facts.target -> ModuleOrigin.SAME
        else -> ModuleOrigin.DISTINCT
    }
    val paired = engineRoot != null && bridges.any { it.first == engineRoot }
    return SourceReview(moduleSignal(origin, paired), origin, anchor, engines.size, bridges.size,
        grouped.getValue(ModuleFamily.SUPPORT).size, paired, engineRoot in facts.mapped, gaps.toList(), rules.version,
        facts.modules.count { it.uncovered && engineRoot != null && it.installation == engineRoot },
        if (unresolved.isEmpty()) UnresolvedKind.NONE else unresolved.singleOrNull() ?: UnresolvedKind.MIXED)
}
