package com.detectany.identity

import java.util.Collections

/** Internal, single-scan protocol. Raw values deliberately have no generated toString. */
enum class ReadState {
    VALUE, ABSENT, UNSUPPORTED, DENIED, NO_PAGE, AMBIGUOUS, CHANGED, TRUNCATED,
    CYCLE, TIMEOUT, ERROR, NOT_APPLICABLE,
}

class Read<out T> private constructor(val state: ReadState, val value: T?) {
    companion object {
        fun <T : Any> of(value: T?): Read<T> =
            if (value == null) missing(ReadState.ABSENT) else Read(ReadState.VALUE, value)

        fun missing(state: ReadState): Read<Nothing> {
            require(state != ReadState.VALUE)
            return Read(state, null)
        }
    }
}

enum class Role { APP_CLASS, APP_CONTEXT, PAGE_CLASS, PAGE_CONTEXT, SDK, SYSTEM, PLATFORM }

class LoaderNode(
    val id: Int,
    val implementationClassName: Read<String>,
    val parentRef: Read<Int>,
    val definedByRef: Read<Int>,
)

class LoaderGraph(roots: Map<Role, Read<Int>>, nodes: List<LoaderNode>) {
    val roots: Map<Role, Read<Int>> = Collections.unmodifiableMap(LinkedHashMap(roots))
    val nodes: List<LoaderNode> = Collections.unmodifiableList(nodes.toList())
}

class Declaration(val name: String, val process: String, val aliasTarget: String? = null)

class ManifestFacts(
    val defaultProcess: Read<String>,
    val status: ReadState,
    activities: List<Declaration>,
    otherProcesses: Set<String>,
) {
    val activities: List<Declaration> = Collections.unmodifiableList(activities.toList())
    val otherProcesses: Set<String> = Collections.unmodifiableSet(otherProcesses.toSet())
}

enum class Layout { APK_ENTRY, EXTRACTED }

class ModuleFacts(
    val layout: Read<Layout>,
    val entry: Read<String>,
    val container: Read<Int>,
    val base: Read<Int>,
    splits: List<Int>,
    val directory: Read<Int>,
    val status: ReadState,
) {
    val splits: List<Int> = Collections.unmodifiableList(splits.toList())
}

class RuntimeFacts(
    val api: Int,
    val tier: Int,
    val graph: LoaderGraph,
    val process: Read<String>,
    val pageClass: Read<String>,
    val component: Read<String>,
    val manifest: ManifestFacts,
    val module: Read<ModuleFacts>,
    val build: Int? = null,
    val major: Int = 1,
    val minor: Int = 0,
    val ownership: OwnershipFacts? = null,
)

/** Optional 1.1 observations. Only the current task, no task identifier or Intent. */
class OwnershipFacts(
    val target: Read<String>,
    val componentPackage: Read<String>,
    val processLabel: Read<String>,
    val operationPackage: Read<String>,
    val attributionPackage: Read<String>,
    val taskTop: Read<String>,
    val taskBase: Read<String>,
    val topClass: Read<String> = Read.missing(ReadState.UNSUPPORTED),
    val uid: UidRefs? = null,
    val baseClass: Read<String> = Read.missing(ReadState.UNSUPPORTED),
) {
    fun withoutPage(): OwnershipFacts {
        val gone = Read.missing(ReadState.CHANGED)
        return OwnershipFacts(target, gone, processLabel, operationPackage, attributionPackage, gone, gone, gone, uid, gone)
    }
}

/** One budget per snapshot, including failed/partial lists. Never return a shortened name. */
class FactBudget(private val expired: () -> Boolean = { false }) {
    private var remaining = 64 * 1024
    fun timedOut() = expired()

    fun text(value: String?): Read<String> {
        if (value == null) return Read.missing(ReadState.ABSENT)
        if (value.length > 4096) return Read.missing(ReadState.TRUNCATED)
        if (value.isBlank() || value.any { it.isISOControl() }) return Read.missing(ReadState.ERROR)
        val size = value.toByteArray(Charsets.UTF_8).size
        if (size > remaining) return Read.missing(ReadState.TRUNCATED)
        remaining -= size
        return Read.of(value)
    }
}

/** Equality references, never Android UIDs. */
class UidRefs(
    val os: Read<Int>, val runtime: Read<Int>, val info: Read<Int>, val installed: Read<Int>,
    val worker: Read<Int> = Read.missing(ReadState.UNSUPPORTED),
    val attribution: Read<Int> = Read.missing(ReadState.UNSUPPORTED),
    val check: ReadState = ReadState.UNSUPPORTED,
)
