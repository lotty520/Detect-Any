package com.detectany.app

import android.os.Build
import com.detectany.collectors.codeintegrity.IntegrityCoverageCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.LinkerCoverageJni
import com.detectany.core.rules.RuleSet
import com.detectany.core.rules.RulesEngine
import java.util.Collections
import java.util.IdentityHashMap

/** Reachable loaders only. Do not retain thread names, stacks, paths or loader identities. */
internal fun loaderCounts(roots: Iterable<ClassLoader?>): String {
    val seen = Collections.newSetFromMap(IdentityHashMap<ClassLoader, Boolean>())
    for (root in roots) {
        var loader = root
        while (loader != null && seen.add(loader)) loader = loader.parent
    }
    val counts = seen.groupingBy {
        when (it.javaClass.name) {
            "java.lang.BootClassLoader" -> "boot"
            "dalvik.system.PathClassLoader" -> "path"
            "dalvik.system.DexClassLoader" -> "dex"
            "dalvik.system.InMemoryDexClassLoader" -> "memory"
            "dalvik.system.DelegateLastClassLoader" -> "delegate"
            else -> "other"
        }
    }.eachCount().toSortedMap()
    return "loaders=${seen.size} " + counts.entries.joinToString(" ") { "${it.key}=${it.value}" }
}

private class ReachableMaps(private val app: DetectAnyApp) : Collector {
    override val id = CollectorId.C6_MEMORY_MAP

    override fun collect(input: ScanInput): CollectorResult {
        val blocked = CollectorResult(id, CollectorResult.Status.BLOCKED)
        return try {
            val spans = LinkerCoverageJni.sample() ?: return blocked
            val roots = mutableListOf(app.classLoader, ClassLoader.getSystemClassLoader(), javaClass.classLoader)
            Thread.getAllStackTraces().keys.forEach { roots.add(it.contextClassLoader) }
            CollectorResult(id, CollectorResult.Status.OK, meta = mapOf("counts" to "${loaderCounts(roots)} $spans"))
        } catch (_: RuntimeException) {
            blocked
        } catch (_: LinkageError) {
            blocked
        }
    }
}

internal fun bridgeState(result: CollectorResult?): String =
    when (result?.meta?.get("nativebridgeError")) {
        "0" -> "clear"
        "1" -> "error"
        "-1" -> "unavailable"
        else -> "unknown"
    }

/** Identical sampling order for an opted-in normal launch and the instrumented control. */
object RuntimeReview {
    fun sample(app: DetectAnyApp, emit: (String) -> Unit) {
        val tier = ScanTier.L2
        val input = ScanInput(tier, Build.VERSION.SDK_INT, app.applicationInfo.targetSdkVersion, null, null)
        val maps = ReachableMaps(app)
        val integrity = IntegrityCoverageCollector(app)
        val rules = RulesEngine(RuleSet(0))
        // Keep maps snapshots separate from the extra C7 reference-file and memory reads.
        val view = DetectionEngine(listOf(maps), rules)
        val checks = DetectionEngine(listOf(integrity), rules)
        fun capture(phase: String, engine: DetectionEngine) {
            val report = engine.scan(input)
            val result = report.collectorResults.single()
            check(report.verdict.riskScore == 0 && result.findings.isEmpty())
            emit("$phase ${result.collector} ${result.status} ${result.meta["counts"] ?: "unavailable"}")
        }
        try {
            capture("before", view)
            val scan = app.scanOrchestrator.scan(tier)
            val byId = scan.collectorResults.associateBy { it.collector }
            val c8 = byId[CollectorId.C8_BEHAVIOR]
            val c7 = byId[CollectorId.C7_CODE_INTEGRITY]
            emit("L2 c7=${c7?.status} c7Flags=${c7?.findings?.size} c8=${c8?.status} bridge=${bridgeState(c8)}")
            capture("after", view)
            capture("after", checks)
        } finally {
            view.shutdown()
            checks.shutdown()
        }
    }
}
