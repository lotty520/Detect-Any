package com.detectany.identity

enum class Owner { SELF, EXTERNAL, OTHER, MISSING, CONFLICT }
enum class LoaderKind { PATH, DEX, MEMORY, DELEGATE_LAST, CUSTOM, OTHER, MISSING }
enum class TaskClass { PAGE, DECLARED, UNDECLARED, MISSING }
enum class Assignment { SAME, DIFFERENT, MISSING, CONFLICT }
enum class Hosting { SUSPECTED_PROXY, UNATTRIBUTED, CONFLICT, LIMITED, ALIGNED }

data class Ownership(
    val target: Owner, val process: Owner, val operation: Owner,
    val top: Owner, val base: Owner, val loader: LoaderKind, val taskState: ReadState,
    val activity: TaskClass, val uid: Assignment,
    val entry: TaskClass, val worker: Assignment, val check: ReadState,
) {
    // EXTERNAL is the same owner as the current foreign task top. OTHER never corroborates it.
    val result: Hosting get() = when {
        target != Owner.SELF || loader == LoaderKind.MISSING -> Hosting.LIMITED
        operation == Owner.CONFLICT || uid == Assignment.CONFLICT || worker == Assignment.CONFLICT -> Hosting.CONFLICT
        top == Owner.EXTERNAL && (operation == Owner.OTHER || process == Owner.OTHER) -> Hosting.CONFLICT
        top == Owner.EXTERNAL && (operation == Owner.EXTERNAL || process == Owner.EXTERNAL) ->
            Hosting.SUSPECTED_PROXY
        top == Owner.EXTERNAL || operation == Owner.OTHER || process == Owner.OTHER ||
            activity == TaskClass.UNDECLARED || uid == Assignment.DIFFERENT -> Hosting.UNATTRIBUTED
        top != Owner.SELF || process != Owner.SELF || operation != Owner.SELF ||
            activity == TaskClass.MISSING || uid == Assignment.MISSING -> Hosting.LIMITED
        worker == Assignment.DIFFERENT || check == ReadState.DENIED -> Hosting.UNATTRIBUTED
        else -> Hosting.ALIGNED
    }

    fun project() = linkedMapOf(
        "ri.hosting" to result.name, "ri.target" to target.name, "ri.procOwner" to process.name,
        "ri.opOwner" to operation.name, "ri.top" to top.name, "ri.base" to base.name,
        "ri.entry" to entry.name, "ri.worker" to worker.name, "ri.opCheck" to check.name,
        "ri.activity" to activity.name, "ri.assignment" to uid.name,
        "ri.kind" to loader.name, "ri.taskState" to taskState.name,
    )

    companion object {
        fun decode(meta: Map<String, String>): Ownership? {
            fun owner(key: String) = Owner.entries.singleOrNull { it.name == meta["ri." + key] }
            val o = Ownership(owner("target") ?: return null, owner("procOwner") ?: return null,
                owner("opOwner") ?: return null, owner("top") ?: return null, owner("base") ?: return null,
                LoaderKind.entries.singleOrNull { it.name == meta["ri.kind"] } ?: return null,
                ReadState.entries.singleOrNull { it.name == meta["ri.taskState"] } ?: return null,
                TaskClass.entries.singleOrNull { it.name == meta["ri.activity"] } ?: return null,
                Assignment.entries.singleOrNull { it.name == meta["ri.assignment"] } ?: return null,
                TaskClass.entries.singleOrNull { it.name == meta["ri.entry"] } ?: return null,
                Assignment.entries.singleOrNull { it.name == meta["ri.worker"] } ?: return null,
                ReadState.entries.singleOrNull { it.name == meta["ri.opCheck"] } ?: return null)
            if (o.target !in listOf(Owner.SELF, Owner.MISSING) || o.process == Owner.CONFLICT ||
                o.top !in listOf(Owner.SELF, Owner.EXTERNAL, Owner.MISSING) || o.base == Owner.CONFLICT ||
                (o.top == Owner.MISSING) != (o.taskState != ReadState.VALUE) ||
                o.top != Owner.EXTERNAL && Owner.EXTERNAL in listOf(o.base, o.process, o.operation) ||
                o.top == Owner.MISSING && o.activity != TaskClass.MISSING ||
                o.top == Owner.EXTERNAL && o.activity in listOf(TaskClass.PAGE, TaskClass.DECLARED) ||
                o.base != Owner.SELF && o.entry in listOf(TaskClass.PAGE, TaskClass.DECLARED) ||
                o.check !in listOf(ReadState.VALUE, ReadState.UNSUPPORTED, ReadState.DENIED, ReadState.ABSENT, ReadState.ERROR) ||
                o.result.name != meta["ri.hosting"]) return null
            return o
        }
    }
}

internal fun ownership(f: RuntimeFacts, features: List<LoaderFeature>, page: Part): Ownership {
    val x = f.ownership
    val self = x?.target?.value
    val top = x?.taskTop?.value
    fun relation(pkg: String?): Owner = when {
        self == null || pkg == null -> Owner.MISSING
        pkg == self -> Owner.SELF
        pkg == top -> Owner.EXTERNAL
        else -> Owner.OTHER
    }
    val operations = listOfNotNull(x?.operationPackage?.value, x?.attributionPackage?.value).distinct()
    val op = if (operations.size > 1) Owner.CONFLICT else relation(operations.singleOrNull())
    val label = x?.processLabel?.value
    val process = when {
        label == null || f.manifest.status != ReadState.VALUE || f.manifest.defaultProcess.value == null -> Owner.MISSING
        label == f.manifest.defaultProcess.value || label in f.manifest.otherProcesses ||
            f.manifest.activities.any { it.process == label } -> Owner.SELF
        else -> relation(label.substringBefore(':')).let { if (it == Owner.SELF) Owner.OTHER else it }
    }
    val ref = f.graph.roots[Role.PAGE_CLASS]?.value
    val type = f.graph.nodes.singleOrNull { it.id == ref }?.implementationClassName?.value
    val kind = when {
        type == null -> LoaderKind.MISSING
        features.singleOrNull { it.ref == ref }?.origin == Origin.NON_PLATFORM -> LoaderKind.CUSTOM
        features.singleOrNull { it.ref == ref }?.origin != Origin.PLATFORM -> LoaderKind.OTHER
        else -> when (type) {
            "dalvik.system.PathClassLoader" -> LoaderKind.PATH
            "dalvik.system.DexClassLoader" -> LoaderKind.DEX
            "dalvik.system.InMemoryDexClassLoader" -> LoaderKind.MEMORY
            "dalvik.system.DelegateLastClassLoader" -> LoaderKind.DELEGATE_LAST
            else -> LoaderKind.OTHER
        }
    }
    val target = if (self != null && x.componentPackage.value == self && page.verdict == Verdict.MATCH)
        Owner.SELF else Owner.MISSING
    fun classify(top: String?, topClass: String?) = when {
        topClass == null || top == null || f.manifest.status != ReadState.VALUE -> TaskClass.MISSING
        top == self && (topClass == f.component.value || topClass == f.pageClass.value) -> TaskClass.PAGE
        top == self && f.manifest.activities.any { it.name == topClass || it.aliasTarget == topClass } -> TaskClass.DECLARED
        else -> TaskClass.UNDECLARED
    }
    val activity = classify(top, x?.topClass?.value)
    val base = classify(x?.taskBase?.value, x?.baseClass?.value)
    val u = x?.uid
    val assignment = when {
        u == null || u.os.value == null || u.runtime.value == null ||
            u.installed.value == null || u.info.value == null -> Assignment.MISSING
        u.os.value != u.runtime.value || u.installed.value != u.info.value -> Assignment.CONFLICT
        u.os.value != u.installed.value -> Assignment.DIFFERENT
        else -> Assignment.SAME
    }
    val worker = when {
        u?.worker?.value == null || u.installed.value == null -> Assignment.MISSING
        u.attribution.value != null && u.attribution.value != u.worker.value -> Assignment.CONFLICT
        u.worker.value == u.installed.value -> Assignment.SAME
        else -> Assignment.DIFFERENT
    }
    return Ownership(target, process, op, relation(top), relation(x?.taskBase?.value), kind,
        if (self == null) ReadState.ERROR else x.taskTop.state, activity, assignment, base, worker, u?.check ?: ReadState.UNSUPPORTED)
}
