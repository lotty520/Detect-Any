package com.detectany.identity

/** This is the only bridge from local facts to the diagnostic map. No open string values. */
fun Interpretation.project(tier: Int): Map<String, String> {
    val extended = protocol == "1.1" && rules == 3 && engine == 2 && ownership != null
    if (!extended && (protocol != "1.0" || rules != 1 || engine != 1 || ownership != null) ||
        baseline != Reference.MISSING ||
        baselineVersion != null || tier !in 2..3) return mapOf("ri.failure" to "ENGINE_FAILED")
    val output = linkedMapOf(
        "ri.version" to protocol, "ri.engine" to engine.toString(), "ri.rules" to rules.toString(), "ri.baseline" to "MISSING",
        "ri.tier" to tier.toString(), "ri.summary" to summary,
        "ri.coverage" to if (complete) "COMPLETE" else "LIMITED",
        "ri.pageSource" to source(Role.PAGE_CLASS, Role.PAGE_CONTEXT).name,
        "ri.nodes" to features.size.toString(),
        "ri.nonPlatform" to features.count { it.origin == Origin.NON_PLATFORM }.toString(),
        "ri.unknown" to features.count { it.feature == Feature.UNKNOWN }.toString(),
    )
    for (key in listOf("process", "manifest", "page", "component", "native")) {
        output["ri.read." + key] = states.getValue(key).name
    }
    for (role in Role.entries) output["ri.root." + role.name] = roles.getValue(role).name
    listOf("process", "component", "loader", "native").zip(parts).forEach { (label, part) ->
        output["ri." + label] = listOf(part.coverage, part.recognition, part.verdict, part.reason)
            .joinToString(" ") { it.name }
    }
    ownership?.let { output.putAll(it.project()) }
    return output
}

/** Strict v1 display decoder. Never forward metadata as arbitrary UI text. */
fun review(meta: Map<String, String>, tier: Int): Map<String, String>? {
    val extended = meta["ri.version"] == "1.1"
    val expectedSize = if (extended) 40 else 27
    if (tier !in 2..3 || meta.keys.count { it.startsWith("ri.") } != expectedSize ||
        meta["ri.tier"] != tier.toString() || meta["ri.baseline"] != "MISSING") return null
    val extra = if (extended) {
        if (meta["ri.rules"] != "3" || meta["ri.engine"] != "2") return null
        Ownership.decode(meta) ?: return null
    } else {
        if (meta["ri.version"] != "1.0" || meta["ri.rules"] != "1" || meta["ri.engine"] != "1") return null
        null
    }
    fun count(key: String) = (0..32).firstOrNull { it.toString() == meta["ri." + key] }
    val size = count("nodes") ?: return null
    val custom = count("nonPlatform") ?: return null
    val unknown = count("unknown") ?: return null
    if (custom > unknown || unknown > size) return null
    val states = listOf("process", "manifest", "page", "component", "native").associateWith { key ->
        ReadState.entries.firstOrNull { it.name == meta["ri.read." + key] } ?: return null
    }
    val roles = Role.entries.associateWith { role ->
        ReadState.entries.firstOrNull { it.name == meta["ri.root." + role.name] } ?: return null
    }
    val shared = when (meta["ri.pageSource"]) {
        "SHARED" -> if (roles[Role.PAGE_CLASS] == ReadState.VALUE && roles[Role.PAGE_CONTEXT] == ReadState.VALUE)
            "SHARED" else return null
        "UNKNOWN" -> "UNKNOWN"
        else -> return null
    }
    val rows = linkedMapOf<String, String>()
    val reasons = linkedMapOf(
        "process" to listOf(Reason.DEFAULT_PROCESS, Reason.DECLARED_PROCESS, Reason.UNDECLARED),
        "component" to listOf(Reason.DECLARED, Reason.ALIAS, Reason.UNDECLARED, Reason.UNVERIFIED, Reason.INCONSISTENT),
        "loader" to listOf(Reason.PLATFORM_ONLY, Reason.UNRECOGNIZED),
        "native" to listOf(Reason.BASE, Reason.SPLIT, Reason.EXTRACTED, Reason.LAYOUT_UNKNOWN, Reason.SKIPPED),
    )
    val parts = reasons.map { (label, allowed) ->
        val raw = meta["ri." + label] ?: return null
        if (raw.length > 80) return null
        val fields = raw.split(' ')
        if (fields.size != 4) return null
        val c = Coverage.entries.singleOrNull { it.name == fields[0] } ?: return null
        val k = Recognition.entries.singleOrNull { it.name == fields[1] } ?: return null
        val v = Verdict.entries.singleOrNull { it.name == fields[2] } ?: return null
        val r = (allowed + Reason.INCOMPLETE).singleOrNull { it.name == fields[3] } ?: return null
        val valid = when (r) {
            Reason.INCOMPLETE -> v == Verdict.UNKNOWN && (c == Coverage.UNAVAILABLE && k == Recognition.NOT_EVALUATED ||
                c == Coverage.PARTIAL && k != Recognition.NOT_EVALUATED)
            Reason.SKIPPED -> c == Coverage.NOT_APPLICABLE && k == Recognition.NOT_EVALUATED && v == Verdict.NOT_APPLICABLE
            else -> c == Coverage.FULL && when (r) {
                Reason.UNDECLARED -> v == Verdict.DIFF && k == Recognition.KNOWN
                Reason.INCONSISTENT -> v == Verdict.CONFLICT && k == Recognition.KNOWN
                Reason.UNVERIFIED, Reason.LAYOUT_UNKNOWN -> v == Verdict.UNKNOWN && k == Recognition.UNKNOWN
                Reason.UNRECOGNIZED -> v == Verdict.UNKNOWN && unknown > 0
                else -> v == Verdict.MATCH && k == Recognition.KNOWN
            }
        }
        if (!valid) return null
        rows[label] = listOf(c.name, k.name, v.name, r.name).joinToString(" / ")
        Part(c, k, v, r)
    }
    if (parts[0].coverage == Coverage.FULL && (states["process"] != ReadState.VALUE ||
            states["manifest"] != ReadState.VALUE) ||
        parts[1].coverage == Coverage.FULL && listOf("page", "component", "manifest").any { states[it] != ReadState.VALUE } ||
        parts[3].coverage == Coverage.FULL && states["native"] != ReadState.VALUE ||
        (parts[3].coverage == Coverage.NOT_APPLICABLE) != (states["native"] == ReadState.NOT_APPLICABLE)) return null
    val pageStates = listOf(roles[Role.PAGE_CLASS], roles[Role.PAGE_CONTEXT])
    if (pageStates.any { it in listOf(ReadState.CHANGED, ReadState.NO_PAGE, ReadState.AMBIGUOUS) } &&
        parts[1].coverage == Coverage.FULL) return null
    val loader = parts[2]
    if ((size == 0) != (loader.coverage == Coverage.UNAVAILABLE) ||
        (size > 0) != roles.containsValue(ReadState.VALUE) ||
        (size > unknown) != (loader.recognition == Recognition.KNOWN) ||
        loader.verdict == Verdict.MATCH && unknown > 0 ||
        loader.coverage == Coverage.FULL && roles.any { (key, state) ->
            state != ReadState.VALUE && !(key == Role.PLATFORM && state == ReadState.ABSENT)
        }) return null
    if (extra != null && (extra.target == Owner.SELF && parts[1].verdict != Verdict.MATCH ||
        extra.loader != LoaderKind.MISSING && roles[Role.PAGE_CLASS] != ReadState.VALUE ||
        extra.loader == LoaderKind.CUSTOM && custom == 0)) return null
    val check = Interpretation("1.0", 1, Reference.MISSING, null, parts[0], parts[1], loader, parts[3],
        emptyList(), roles, ownership = extra)
    val coverage = if (check.complete) "COMPLETE" else "LIMITED"
    if (meta["ri.summary"] != check.summary || meta["ri.coverage"] != coverage) return null
    val hostRows = if (extra == null) emptyMap() else linkedMapOf(
        "Proxy hosting" to extra.result.name, "Target page" to extra.target.name,
        "Process owner" to extra.process.name, "Operation owner" to extra.operation.name,
        "Entry component" to extra.entry.name, "Worker UID" to extra.worker.name, "AppOps check" to extra.check.name,
        "Task component" to extra.activity.name, "UID assignment" to extra.uid.name,
        "Task top" to extra.top.name, "Task base" to extra.base.name,
        "Task read" to extra.taskState.name, "Page loader" to extra.loader.name)
    return linkedMapOf("Assessment" to check.summary, "Coverage" to coverage,
        "Engine / baseline" to (if (extended) "2 / MISSING" else "1 / MISSING"), "Nodes / non-platform / unknown" to "$size / $custom / $unknown") +
        hostRows + rows + mapOf("Page loader source" to shared) + roles.entries.associate { it.key.name to it.value.name } +
        states.entries.associate { "Read " + it.key to it.value.name }
}
