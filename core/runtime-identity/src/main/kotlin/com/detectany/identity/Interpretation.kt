package com.detectany.identity

import com.detectany.identity.ReadState.*
import com.detectany.identity.Verdict.*

enum class Verdict { MATCH, DIFF, CONFLICT, UNKNOWN, NOT_APPLICABLE }
enum class Coverage { FULL, PARTIAL, UNAVAILABLE, NOT_APPLICABLE }
enum class Recognition { KNOWN, UNKNOWN, NOT_EVALUATED }
enum class Origin { PLATFORM, NON_PLATFORM, UNKNOWN }
enum class Relation { SAME, DIFFERENT, UNKNOWN }
enum class Source { SHARED, UNKNOWN, INDEPENDENT }
enum class Feature { PLATFORM, EXTENSION, UNKNOWN }
enum class Reference { MISSING, MISMATCH, AVAILABLE }
enum class Reason {
    DEFAULT_PROCESS, DECLARED_PROCESS, UNDECLARED, ALIAS, DECLARED, UNVERIFIED, INCONSISTENT,
    BASE, SPLIT, EXTRACTED, LAYOUT_UNKNOWN, PLATFORM_ONLY, EXTENSION, UNRECOGNIZED,
    INCOMPLETE, VERSION, STRUCTURE, TIMEOUT, CAPTURE_FAILED, ENGINE_FAILED, SKIPPED,
}

class Rules(val version: Int = 1, extensions: Set<String> = emptySet(), val format: Int = 1) {
    val extensions: Set<String> = java.util.Collections.unmodifiableSet(extensions.toSet())
}

// A baseline only authorizes the declared build and explicitly reviewed extension roles.
class Baseline(val version: Int, val build: Int, val defaultProcess: String, allowed: Set<String>) {
    val allowed: Set<String> = java.util.Collections.unmodifiableSet(allowed.toSet())
}

data class LoaderFeature(val ref: Int, val system: Relation, val origin: Origin, val feature: Feature)
data class Part(val coverage: Coverage, val recognition: Recognition, val verdict: Verdict, val reason: Reason)
data class Interpretation(
    val protocol: String,
    val rules: Int,
    val baseline: Reference,
    val baselineVersion: Int?,
    val process: Part,
    val component: Part,
    val loader: Part,
    val native: Part,
    val features: List<LoaderFeature>,
    val roles: Map<Role, ReadState>,
    val engine: Int = 1,
    val refs: Map<Role, Int?> = emptyMap(),
    val states: Map<String, ReadState> = emptyMap(),
    val ownership: Ownership? = null,
) {
    val parts get() = listOf(process, component, loader, native)
    val complete get() = parts.all { it.verified() } && (ownership == null ||
        ownership.result == Hosting.ALIGNED || ownership.result == Hosting.SUSPECTED_PROXY)
    val summary get() = when {
        ownership?.result == Hosting.SUSPECTED_PROXY || parts.any { it.verdict == DIFF } -> "DIFFERENCE"
        complete -> "NO_DIFFERENCE"
        else -> "UNKNOWN"
    }

    fun source(a: Role, b: Role): Source {
        val first = refs[a] ?: return Source.UNKNOWN
        return if (first == refs[b]) Source.SHARED else Source.UNKNOWN
    }
}

private fun Part.verified() =
    coverage == Coverage.FULL && verdict in listOf(MATCH, DIFF) ||
        coverage == Coverage.NOT_APPLICABLE && verdict == Verdict.NOT_APPLICABLE

private fun unavailable(reason: Reason) = Part(Coverage.UNAVAILABLE, Recognition.NOT_EVALUATED, UNKNOWN, reason)
private fun partial(known: Boolean = false) =
    Part(Coverage.PARTIAL, if (known) Recognition.KNOWN else Recognition.UNKNOWN, UNKNOWN, Reason.INCOMPLETE)
private fun full(verdict: Verdict, reason: Reason) =
    Part(Coverage.FULL, if (verdict == UNKNOWN) Recognition.UNKNOWN else Recognition.KNOWN, verdict, reason)

private fun valid(f: RuntimeFacts): Boolean {
    val g = f.graph
    val m = f.manifest
    if (f.api !in 24..999 || f.tier !in 2..3 || f.minor < 0 || g.nodes.size > 32 ||
        g.roots.size != Role.entries.size || m.activities.size + m.otherProcesses.size > 256) return false
    val ids = g.nodes.map { it.id }.toSet()
    if (ids.size != g.nodes.size || ids.any { it !in 1..32 }) return false
    fun ref(r: Read<Int>) = r.value == null || r.value in ids
    val reachable = g.roots.values.mapNotNull { it.value }.toMutableSet()
    val byId = g.nodes.associateBy { it.id }
    val queue = reachable.toMutableList()
    var cursor = 0
    while (cursor < queue.size) {
        val node = byId[queue[cursor++]] ?: return false
        for (id in listOfNotNull(node.parentRef.value, node.definedByRef.value)) {
            if (reachable.add(id)) queue.add(id)
        }
    }
    if (reachable != ids) return false
    val budget = FactBudget()
    fun name(s: String?) = s == null || budget.text(s).state == VALUE && '/' !in s
    if (!g.roots.values.all(::ref) || !g.nodes.all {
            ref(it.parentRef) && ref(it.definedByRef) && name(it.implementationClassName.value)
        }) return false
    if (!name(f.process.value) || !name(f.component.value) || !name(f.pageClass.value) ||
        !name(m.defaultProcess.value) || !m.activities.all { name(it.name) && name(it.process) && name(it.aliasTarget) } ||
        !m.otherProcesses.all(::name)) return false
    f.ownership?.let { x ->
        x.uid?.let { u ->
            if (listOf(u.os, u.runtime, u.info, u.installed, u.worker, u.attribution).any { it.value != null && it.value !in 1..6 }) return false
        }
        if (f.minor < 1 || !listOf(x.target, x.componentPackage, x.processLabel, x.operationPackage,
                x.attributionPackage, x.taskTop, x.taskBase, x.topClass, x.baseClass).all { name(it.value) }) return false
    }
    val module = f.module.value ?: return true
    return module.splits.size <= 64 &&
        (module.splits + listOfNotNull(module.base.value, module.directory.value, module.container.value)).all { it in 1..67 } &&
        (module.entry.value?.let { !it.startsWith('/') && budget.text(it).state == VALUE } ?: true)
}

private fun loaders(g: LoaderGraph, rules: Rules, baseline: Baseline?): Pair<Part, List<LoaderFeature>> {
    val anchor = g.roots.getValue(Role.PLATFORM)
    val system = g.roots.getValue(Role.SYSTEM).value
    val features = g.nodes.sortedBy { it.id }.map { n ->
        val relation = when (system) {
            null -> Relation.UNKNOWN
            n.id -> Relation.SAME
            else -> Relation.DIFFERENT
        }
        val origin = when {
            anchor.state !in listOf(VALUE, ABSENT) || n.definedByRef.state !in listOf(VALUE, ABSENT) -> Origin.UNKNOWN
            n.definedByRef.value == anchor.value -> Origin.PLATFORM
            n.definedByRef.state == VALUE -> Origin.NON_PLATFORM
            else -> Origin.UNKNOWN
        }
        val feature = when {
            n.implementationClassName.value == null -> Feature.UNKNOWN
            origin == Origin.PLATFORM -> Feature.PLATFORM
            origin == Origin.NON_PLATFORM && n.implementationClassName.value in rules.extensions -> Feature.EXTENSION
            else -> Feature.UNKNOWN
        }
        LoaderFeature(n.id, relation, origin, feature)
    }
    val byId = g.nodes.associateBy { it.id }
    fun bounded(node: LoaderNode): Boolean {
        var current = node
        repeat(8) {
            if (current.parentRef.state == ABSENT) return true
            current = byId[current.parentRef.value] ?: return false
        }
        return false
    }
    val complete = g.roots.all { (role, r) -> r.state == VALUE || (role == Role.PLATFORM && r.state == ABSENT) } &&
        g.nodes.all { it.implementationClassName.state == VALUE &&
            it.definedByRef.state in listOf(VALUE, ABSENT) && bounded(it) }
    val extensions = features.filter { it.feature == Feature.EXTENSION }
    val known = features.any { it.feature != Feature.UNKNOWN }
    val result = when {
        features.isEmpty() -> unavailable(Reason.INCOMPLETE)
        !complete -> partial(known)
        features.any { it.feature == Feature.UNKNOWN } ->
            full(UNKNOWN, Reason.UNRECOGNIZED).copy(recognition = if (known) Recognition.KNOWN else Recognition.UNKNOWN)
        extensions.isEmpty() -> full(MATCH, Reason.PLATFORM_ONLY)
        baseline == null || extensions.any { byId.getValue(it.ref).implementationClassName.value !in baseline.allowed } ->
            full(UNKNOWN, Reason.UNVERIFIED).copy(recognition = Recognition.KNOWN)
        else -> full(MATCH, Reason.EXTENSION)
    }
    return result to features
}

private fun process(f: RuntimeFacts): Part {
    val m = f.manifest
    val value = f.process.value ?: return if (m.defaultProcess.value != null || m.activities.isNotEmpty() ||
        m.otherProcesses.isNotEmpty()) partial() else unavailable(Reason.INCOMPLETE)
    val default = value == m.defaultProcess.value
    val declared = value in m.otherProcesses || m.activities.any { it.process == value }
    return when {
        m.status != VALUE || m.defaultProcess.value == null -> partial(default || declared)
        default -> full(MATCH, Reason.DEFAULT_PROCESS)
        declared -> full(MATCH, Reason.DECLARED_PROCESS)
        else -> full(DIFF, Reason.UNDECLARED)
    }
}

private fun component(f: RuntimeFacts): Part {
    if (f.component.value == null && f.pageClass.value == null) return unavailable(Reason.INCOMPLETE)
    if (f.manifest.status != VALUE || f.component.value == null || f.pageClass.value == null) return partial()
    val matches = f.manifest.activities.filter { it.name == f.component.value }
    val activity = matches.singleOrNull() ?: return if (matches.isEmpty()) full(DIFF, Reason.UNDECLARED)
        else full(CONFLICT, Reason.INCONSISTENT)
    return when {
        (activity.aliasTarget ?: activity.name) != f.pageClass.value -> full(UNKNOWN, Reason.UNVERIFIED)
        f.process.value == null -> partial(true)
        activity.process != f.process.value -> full(CONFLICT, Reason.INCONSISTENT)
        activity.aliasTarget != null -> full(MATCH, Reason.ALIAS)
        else -> full(MATCH, Reason.DECLARED)
    }
}

private fun native(f: RuntimeFacts): Part {
    val m = f.module.value ?: return if (f.module.state == ReadState.NOT_APPLICABLE)
        Part(Coverage.NOT_APPLICABLE, Recognition.NOT_EVALUATED, Verdict.NOT_APPLICABLE, Reason.SKIPPED)
        else unavailable(Reason.INCOMPLETE)
    val ref = m.container.value ?: return partial()
    val entry = m.entry.value ?: return partial()
    if (m.status != VALUE || m.layout.value == null) return partial()
    return when (m.layout.value) {
        Layout.APK_ENTRY -> when {
            !Regex("lib/(arm64-v8a|armeabi-v7a)/libdetectany_native[.]so").matches(entry) -> full(UNKNOWN, Reason.LAYOUT_UNKNOWN)
            ref == m.base.value -> full(MATCH, Reason.BASE)
            ref in m.splits -> full(MATCH, Reason.SPLIT)
            else -> full(UNKNOWN, Reason.LAYOUT_UNKNOWN)
        }
        else -> if (entry == "libdetectany_native.so" && ref == m.directory.value) full(MATCH, Reason.EXTRACTED)
            else full(UNKNOWN, Reason.LAYOUT_UNKNOWN)
    }
}

fun interpret(facts: RuntimeFacts, rules: Rules, baseline: Baseline? = null): Interpretation {
    val f = facts
    val error = when {
        f.major != 1 || rules.format != 1 || rules.version !in 1..9999 -> Reason.VERSION
        !valid(f) || baseline != null && baseline.version !in 1..9999 -> Reason.STRUCTURE
        else -> null
    }
    if (error != null) {
        val p = unavailable(error)
        return Interpretation("unsupported", 0, Reference.MISSING, null, p, p, p, p, emptyList(), emptyMap())
    }
    val reference = when {
        baseline == null -> Reference.MISSING
        baseline.build != f.build || baseline.defaultProcess != f.manifest.defaultProcess.value -> Reference.MISMATCH
        else -> Reference.AVAILABLE
    }
    val (loader, features) = loaders(f.graph, rules, baseline.takeIf { reference == Reference.AVAILABLE })
    val page = component(f)
    val extended = f.minor >= 1 && rules.version == 3
    return Interpretation("1." + f.minor, rules.version, reference, baseline?.version, process(f), page,
        loader, native(f), features, Role.entries.associateWith { f.graph.roots.getValue(it).state },
        engine = if (extended) 2 else 1,
        ownership = if (extended) ownership(f, features, page) else null,
        refs = Role.entries.associateWith { f.graph.roots.getValue(it).value },
        states = mapOf("process" to f.process.state, "manifest" to f.manifest.status,
            "page" to f.pageClass.state, "component" to f.component.state,
            "native" to (f.module.value?.status ?: f.module.state)))
}
