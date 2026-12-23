package com.detectany.collectors.virtualenv

import com.detectany.identity.*
import java.util.IdentityHashMap

internal inline fun <T : Any> observe(block: () -> T?): Read<T> = try {
    Read.of(block())
} catch (_: SecurityException) {
    Read.missing(ReadState.DENIED)
} catch (_: LinkageError) {
    Read.missing(ReadState.UNSUPPORTED)
} catch (_: Exception) {
    Read.missing(ReadState.ERROR)
}

internal fun <T : Any, U : Any> Read<T>.convert(fn: (T) -> Read<U>): Read<U> =
    value?.let(fn) ?: Read.missing(state)

/** Read all roots before following any edges. The live object table dies with this call. */
internal fun <T : Any> readGraph(
    budget: FactBudget,
    root: (Role) -> Read<T>,
    name: (T) -> String,
    parent: (T) -> T?,
    definedBy: (T) -> T?,
): LoaderGraph {
    val seen = IdentityHashMap<T, Int>()
    val queue = ArrayList<Pair<T, Int>>()
    val nodes = ArrayList<LoaderNode>()
    fun link(read: Read<T>, depth: Int): Read<Int> = read.convert { obj ->
        val id = seen[obj]
        when {
            id != null -> Read.of(id)
            depth > 8 || queue.size == 32 -> Read.missing(ReadState.TRUNCATED)
            else -> {
                queue.add(obj to depth)
                seen[obj] = queue.size
                Read.of(queue.size)
            }
        }
    }
    val roots = Role.entries.associateWith { role ->
        if (budget.timedOut()) Read.missing(ReadState.TIMEOUT) else link(root(role), 1)
    }
    while (nodes.size < queue.size) {
        val (obj, depth) = queue[nodes.size]
        fun edge(get: (T) -> T?) = if (budget.timedOut()) Read.missing(ReadState.TIMEOUT)
            else link(observe { get(obj) }, depth + 1)
        val type = if (budget.timedOut()) Read.missing(ReadState.TIMEOUT)
            else observe { name(obj) }.convert(budget::text)
        nodes.add(LoaderNode(nodes.size + 1, type, edge(parent), edge(definedBy)))
    }
    // A definition edge may legitimately be a self-reference. Only parent cycles are invalid.
    for (node in nodes) {
        val visited = HashSet<Int>()
        var current = node
        while (visited.add(current.id)) {
            val next = current.parentRef.value ?: break
            if (next in visited) {
                nodes[current.id - 1] = LoaderNode(current.id, current.implementationClassName,
                    Read.missing(ReadState.CYCLE), current.definedByRef)
                break
            }
            current = nodes[next - 1]
        }
    }
    return LoaderGraph(roots, nodes)
}

internal fun LoaderGraph.withoutPage(): LoaderGraph {
    val retained = roots.mapValues { (role, r) ->
        if (role == Role.PAGE_CLASS || role == Role.PAGE_CONTEXT) Read.missing(ReadState.CHANGED) else r
    }
    val ids = retained.values.mapNotNull { it.value }.toMutableSet()
    do {
        val count = ids.size
        nodes.filter { it.id in ids }.forEach {
            it.parentRef.value?.let(ids::add)
            it.definedByRef.value?.let(ids::add)
        }
    } while (count != ids.size)
    return LoaderGraph(retained, nodes.filter { it.id in ids })
}
