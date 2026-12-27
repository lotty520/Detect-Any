package com.detectany.core.nativeplatform.views

import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.TriplePathExecutor

/** Shared observation semantics. All protocol inputs and diagnostics remain process-local. */
object BehaviorViews {
    enum class Reply { UNKNOWN, UNSUPPORTED, GATED, DIFFERENT, ERROR, MATCH, MATCH_WITH_ERROR }
    enum class Comparison { UNAVAILABLE, SAME, FIELDS, EXISTENCE, ERRNO }
    enum class Label { UNAVAILABLE, OTHER, DENIED }

    fun processAbi(compiled: String, is64Bit: Boolean): String = when {
        compiled == "arm64-v8a" && is64Bit -> compiled
        compiled == "armeabi-v7a" && !is64Bit -> compiled
        else -> "unknown"
    }

    fun complete(abi: String, head: String): Boolean {
        val ret = head.substringBefore(';').removePrefix("ret=").toLongOrNull() ?: return false
        return (abi == "arm64-v8a" || abi == "armeabi-v7a") && ret >= 0 &&
            head == "ret=$ret;errno=0;complete=1"
    }

    class Response(val reply: Reply, val local: LongArray? = null)

    fun reply(abi: String, expected: Long, allowed: () -> Boolean, invoke: () -> LongArray): Response {
        if (abi == "armeabi-v7a") return Response(Reply.UNSUPPORTED)
        if (abi != "arm64-v8a") return Response(Reply.UNKNOWN)
        if (!allowed()) return Response(Reply.GATED)
        val result = invoke()
        check(result.size == 3)
        return Response(when {
            result[0] == expected && result[1] == 0L -> Reply.MATCH
            result[0] == expected -> Reply.MATCH_WITH_ERROR
            result[1] > 0 -> Reply.ERROR
            else -> Reply.DIFFERENT
        }, result)
    }

    fun labels(control: String, labels: Collection<String>, read: (String) -> LongArray): List<Label> {
        val baseline = read(control)
        if (baseline[0] < 0 || baseline[1] != 22L) return emptyList()
        return labels.map { name ->
            val result = read(name)
            when {
                result[0] < 0 -> Label.UNAVAILABLE
                result[1] == 1L -> Label.DENIED
                else -> Label.OTHER
            }
        }
    }

    fun compare(diff: TriplePathExecutor.TripleDiff): Comparison = when (diff.svcVsLibc?.kind) {
        TriplePathExecutor.MismatchKind.SVC_LIBC_FIELDS -> Comparison.FIELDS
        TriplePathExecutor.MismatchKind.SVC_LIBC_EXISTENCE -> Comparison.EXISTENCE
        TriplePathExecutor.MismatchKind.SVC_LIBC_ERRNO -> Comparison.ERRNO
        else -> if (diff.svc.state == PathState.INACCESSIBLE ||
            diff.libc.state == PathState.INACCESSIBLE) Comparison.UNAVAILABLE else Comparison.SAME
    }
}
