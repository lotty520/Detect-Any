package com.detectany.app

import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.core.nativeplatform.SyscallBackend
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import org.junit.Assert.assertEquals
import org.junit.Test

internal fun legacySlots(kind: String): List<String> =
    requireNotNull(LegacyL1ScopeTest::class.java.getResourceAsStream("/legacy-l1.scope"))
        .bufferedReader().useLines { lines ->
            lines.filter { it.startsWith("$kind ") }.flatMap { it.substringAfter(' ').split(' ') }.toList()
        }.also { require(it.isNotEmpty() && it.distinct().size == it.size) }

/** COL-FR-003. Keep the entire quick plan scheduled while varying one target at a time. */
open class LegacyL1PathTest {
    private val paths = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db).paths
    private val quick = paths.filter { it.confidence != Confidence.C }
    private val input = ScanInput(ScanTier.L1, 35, 35, null, null)
    private val file = StatOutcome.Ok(1, 2, 0x8000, 3, 4, 5, 6)
    private val missing = StatOutcome.Errno(2)
    private val denied = StatOutcome.Errno(13)
    private val failed = StatOutcome.Errno(5)

    private data class Views(
        val direct: StatOutcome?,
        val libc: StatOutcome,
        val java: StatOutcome,
        val confirm: PathState? = null,
    )

    protected open fun runCollector(
        backend: SyscallBackend, java: TriplePathExecutor.JavaStatView,
    ): CollectorResult = PathProbeCollector(paths, TriplePathExecutor(backend, java)).collect(input)

    private fun collect(views: List<Views>): CollectorResult {
        val targets = quick.map { it.path }
        val planned = targets.zip(views).toMap()
        val calls = mutableListOf<Pair<String, String>>()
        val backend = object : SyscallBackend {
            override fun statSvc(path: String): StatOutcome {
                calls += path to "direct"
                return planned.getValue(path).direct ?: error("fixture")
            }
            override fun statLibc(path: String): StatOutcome {
                calls += path to "libc"
                return planned.getValue(path).libc
            }
            override fun existenceSvc(path: String): PathState {
                calls += path to "confirm"
                return requireNotNull(planned.getValue(path).confirm)
            }
        }
        val result = runCollector(backend) { path ->
            calls += path to "java"
            planned.getValue(path).java
        }
        // Assert outside collect(), which deliberately converts thrown probes into failures.
        val expected = planned.flatMap { (path, v) ->
            buildList {
                add(path to "direct")
                if (v.direct != null) {
                    add(path to "libc")
                    if (v.direct.state != PathState.INACCESSIBLE) add(path to "java")
                    if (v.confirm != null) add(path to "confirm")
                }
            }
        }
        assertEquals(expected, calls)
        return result
    }

    @Test fun channelsAndCoverageByTarget() {
        assertEquals(legacySlots("C1.target"), quick.map { it.id })
        val absent = Views(missing, missing, missing)
        val refusal = Views(denied, missing, missing)
        val failure = Views(failed, missing, missing)
        for ((index, target) in quick.withIndex()) {
            val seen = mutableSetOf<String>()
            val n = quick.size
            fun check(branches: String, view: Views, counts: PathCoverage, vararg evidence: String) {
                val result = collect(List(n) { if (it == index) view else absent })
                assertEquals(branches, counts, PathCoverage.from(result))
                assertEquals(branches, evidence.toList(), result.findings.map { it.raw["kind"] ?: it.ruleId })
                for ((finding, kind) in result.findings.zip(evidence)) {
                    val expected = when {
                        kind.startsWith("SVC_LIBC_") -> "triple.svc_libc.${target.id}" to Confidence.A
                        kind.startsWith("JAVA_NATIVE_") -> "triple.java_native.${target.id}" to Confidence.B
                        else -> target.id to target.confidence
                    }
                    assertEquals(branches, expected, finding.ruleId to finding.confidence)
                }
                seen += branches.split(' ')
            }
            val present = PathCoverage(1, n - 1, 0, 0)
            val none = PathCoverage(0, n, 0, 0)
            val partial = PathCoverage(0, n - 1, 1, 0)
            check("absent all-resolved", absent, none)
            check("present native-match java-match", Views(file, file, file), present, target.id)
            check("denied java-skipped partial", refusal, partial)
            check("failed", failure, partial.copy(failed = 1))
            check("thrown", failure.copy(direct = null), partial.copy(failed = 1))
            check("native-incomparable", Views(file, denied, file), present, target.id)
            check("native-existence", Views(missing, file, missing), none, "SVC_LIBC_EXISTENCE")
            check("native-errno", absent.copy(direct = StatOutcome.Errno(20)), none, "SVC_LIBC_ERRNO")
            check("native-fields java-size", Views(file, file.copy(ino = 7), file.copy(size = 8)),
                present, "SVC_LIBC_FIELDS", "JAVA_NATIVE_SIZE", target.id)
            check("java-denied", Views(file, file, denied), present, target.id)
            check("java-confirmed", Views(file, file, missing, PathState.PRESENT),
                present, "JAVA_NATIVE_EXISTENCE", target.id)
            for (confirmation in listOf(PathState.ABSENT, PathState.INACCESSIBLE)) {
                check("java-unstable", Views(file, file, missing, confirmation), present, target.id)
            }
            for ((branch, failures) in listOf("all-denied" to 0, "all-failed" to n, "mixed-blocked" to 1)) {
                val blocked = collect(List(n) { if ((it + n - index) % n < failures) failure else refusal })
                assertEquals(CollectorResult.Status.BLOCKED, blocked.status)
                assertEquals(PathCoverage(0, 0, n, failures), PathCoverage.from(blocked))
                assertEquals(0, blocked.findings.size)
                seen += branch
            }
            assertEquals(target.id, legacySlots("C1.branch").toSet(), seen)
        }
    }
}
