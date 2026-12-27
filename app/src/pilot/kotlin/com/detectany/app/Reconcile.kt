package com.detectany.app

import com.detectany.sdk.internal.Sample

import com.detectany.core.engine.ScoreModel
import com.detectany.core.model.Finding
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.engine.*
import com.detectany.feature.report.ReportPresenter
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier

internal fun evaluate(facts: AcceptedFacts): DecisionResult =
    QuickStrategy().evaluate(facts, QuickStrategy.Snapshot.ANDROID_V26_RULES_4)

/** Report only failure classes. Assertion messages must not contain private readings. */
internal fun differences(
    facts: AcceptedFacts, findings: List<Finding>, decision: DecisionResult, refs: List<List<Long>>,
): Set<String> = buildSet {
    val hits = RulesEngine(BundledRuleSet.ruleSet).evaluate(findings)
    val old = ScoreModel().score(findings, hits)
    if (!facts.scanId().contentEquals(decision.scanId())) add("round")
    if (decision.coverage != facts.coverage) add("coverage")
    if (facts.hasEvidenceInput) {
        if (decision.score != old.riskScore) add("score")
        if (decision.conclusive != old.conclusive) add("verdict")
    } else if (decision.score != null || decision.conclusive != null) add("unavailable")
    if (old.frameworkScores != decision.domains) add("domain")
    if (hits.associate { it.rule.id to it.rule.weight } != decision.bonuses) add("bonus")
    if (decision.evidence.map { it.references } != refs) add("reference")
    if (decision.evidence.size != findings.size || decision.evidence.zip(findings).any { (e, f) ->
        e.id != f.ruleId || e.grade != f.confidence.name || e.category != f.category.name ||
            e.framework != f.framework || e.source != f.collector.ordinal + 1
    }) add("trace")
    val replay = DetectionEngine(emptyList(), RulesEngine(BundledRuleSet.ruleSet))
    try {
        val report = replay.scan(ScanInput(ScanTier.L1, 35, 35, null, null), ScanTier.L1, findings)
        if (ReportPresenter.present(report).riskTypes.map { it.code.drop(1).toInt() } != decision.riskCodes) add("codes")
    } finally {
        replay.shutdown()
    }
}

internal fun pathRefs(facts: AcceptedFacts, findings: List<Finding>): List<List<Long>> {
    val item = facts.items.single { it.capability == PilotPlan.PATH }
    val paths = com.detectany.data.signature.LocalAppLists.EMPTY
        .collectorEntries(com.detectany.data.signature.BundledSignatureDb.db).paths
        .filter { it.confidence != com.detectany.core.model.Confidence.C }
    return findings.map { finding ->
        val index = paths.indexOfFirst { finding.raw["path"] == it.path }
        require(index >= 0)
        listOf((item.id.toLong() shl 32) or (index + 1).toLong())
    }
}

internal fun propertyRefs(
    findings: List<Finding>, first: List<Sample>, extra: Map<Int, Sample>, second: Sample,
): List<List<Long>> {
    fun ref(item: Int, index: Int) = (item.toLong() shl 32) or index.toLong()
    val labels = listOf("fingerprint", "incremental", "tags", "model", "device", "brand")
    return findings.map { f ->
        when (f.ruleId) {
            "prop.riru_bridge" -> listOf(ref(12, 101), ref(12, 2))
            "prop.zygisk_denylists" -> listOf(ref(12, 3))
            "prop.magisk_version" -> listOf(ref(12, 4))
            "prop.kcmdline_loaded" -> listOf(ref(12, 5))
            "prop.test_keys" -> listOf(ref(12, 102), ref(12, 10))
            "prop.verified_boot_lie" -> buildList {
                add(ref(14, 2))
                if (second.value == null) add(ref(14, 1))
                for (i in 3..4) if (first[i-1].value != null) add(ref(12, i))
            }
            else -> {
                val i = labels.indexOf(f.ruleId.removePrefix("prop.build_pair."))
                check(i >= 0)
                listOf(ref(13, i + 1)) + (6 + i*2..7 + i*2).map {
                    if (it in extra) ref(13, 100 + it) else ref(12, it)
                }
            }
        }
    }
}
