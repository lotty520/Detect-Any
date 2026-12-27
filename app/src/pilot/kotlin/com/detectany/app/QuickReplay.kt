package com.detectany.app

import com.detectany.sdk.internal.Sample
import com.detectany.sdk.internal.properties

import com.detectany.core.engine.*
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.core.rules.*
import com.detectany.engine.*
import com.detectany.protocol.v1.Reading

/** Only aggregates survive a round. No app history, signature updates or export. */
internal data class Comparison(
    val legacy: Int, val compatible: Int?, val candidate: Int?,
    val pathResolved: Int, val propertyResolved: Int, val propertyAttempts: Int,
    val extras: Int, val differences: Set<String>, val revisions: Set<String>,
    val scanUs: Long, val projectionUs: Long, val evaluationUs: Long,
)

internal fun quickReplay(
    input: ScanInput, plan: QuickPlan, backend: SyscallBackend, view: TriplePathExecutor.JavaStatView,
    read: (String) -> Sample, extras: List<Finding> = emptyList(),
): Comparison {
    require(input.tier == ScanTier.L1)
    val entries = plan.entries
    val paths = PathCapture(entries.paths, backend, view)
    val properties = PropertyCapture(entries.properties, read)
    val rules = RulesEngine(BundledRuleSet.ruleSet)
    val engine = DetectionEngine(listOf(paths, properties), rules)
    val start = System.nanoTime()
    val original = try {
        engine.scan(input, ScanTier.L1, extras)
    } finally {
        engine.shutdown()
    }
    val sampled = System.nanoTime()
    check(original.extraFindings == extras)
    val path = original.collectorResults.single { it.collector == CollectorId.C1_PATH }
    val prop = original.collectorResults.single { it.collector == CollectorId.C3_PROPERTY }
    check(prop.status == CollectorResult.Status.OK && paths.rows.size == 4)
    val old = path.findings + prop.findings
    val verdict = ScoreModel().score(old, rules.evaluate(old))
    val count = properties.count
    return properties.consume { first, supplemental, second ->
        val round = PilotRound(PilotPlan.PATH, PilotPlan.TARGET, PilotPlan.PAIR, PilotPlan.BOOT)
        val condition = requireNotNull(plan.targets.conditions.single { it.second != null }.second)
        val blocks = round.properties(first, supplemental, second, condition)
        val facts = round.admit(round.paths(paths.rows), *blocks.toTypedArray())
        val admitted = System.nanoTime()
        val candidate = evaluate(facts)
        val summary = SummaryFormatter().format(candidate, SummaryFormatter.Access.BUSINESS_V1)
        val finished = System.nanoTime()
        val refs = pathRefs(facts, path.findings) + propertyRefs(prop.findings, first, supplemental, second)
        val errors = differences(facts, old, candidate, refs).toMutableSet()
        val revisions = mutableSetOf<String>()
        if (facts.items.any { it.status == AcceptedFacts.Status.INVALID }) errors.add("invalid")
        val pc = requireNotNull(PathCoverage.from(path))
        val counts = facts.items.first().counts
        if (counts == null || counts.present != pc.present || counts.absent != pc.absent ||
            counts.inaccessible != pc.inaccessible || counts.failed != pc.failed) errors.add("counts")
        if (summary.risk?.score != candidate.score || summary.coverage != facts.coverage) errors.add("summary")
        val samples = first + supplemental.values + second
        if (samples.any { it.value != null && !it.intact }) revisions.add("c3-truncated")
        if (samples.any { it.state == Reading.NO_VALUE || it.state == Reading.READ_FAILED }) revisions.add("c3-unknown")
        // A lossy reading never earns an equivalence claim. Keep the candidate separately.
        val replay = QuickStrategy().evaluate(facts, QuickStrategy.Snapshot.LEGACY_COVERAGE_REPLAY)
        if (replay.coverage.name != original.coverage.state.name) errors.add("legacy-coverage")
        if (replay.score != candidate.score || replay.conclusive != candidate.conclusive) errors.add("strategy")
        if (replay.coverage != candidate.coverage && revisions.isEmpty()) revisions.add("c3-limited")
        val compatible = replay.score.takeUnless { "c3-truncated" in revisions || errors.isNotEmpty() }
        Comparison(verdict.riskScore, compatible, candidate.score, pc.resolved,
            first.count { it.intact }, count, original.extraFindings.size, errors, revisions,
            (sampled-start)/1000, (admitted-sampled)/1000, (finished-admitted)/1000)
    }
}
