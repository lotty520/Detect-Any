package com.detectany.app

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportPresenter
import com.detectany.feature.report.RootCorrelation

internal enum class MountRole { MODULE, TARGET, ART }

// APR-FR-006. Test-only projections of one completed scan, never a new device observation.
internal enum class RootProjection(val drop: Set<MountRole> = emptySet()) {
    ORIGINAL, WITHOUT_COUNT, WITHOUT_RUNNER, WITHOUT_BOTH, INDEPENDENT,
    DROP_MODULE(setOf(MountRole.MODULE)),
    DROP_TARGET(setOf(MountRole.TARGET)),
    DROP_ART(setOf(MountRole.ART)),
    DROP_PAIR(setOf(MountRole.MODULE, MountRole.TARGET)),
    DROP_MODULE_ART(setOf(MountRole.MODULE, MountRole.ART)),
    DROP_TARGET_ART(setOf(MountRole.TARGET, MountRole.ART)),
    DROP_ALL_THREE(MountRole.entries.toSet());

    val independent get() = this == INDEPENDENT || drop.isNotEmpty()

    private fun omit(f: Finding): Boolean = when (f.collector) {
        CollectorId.C2_MOUNT -> f.ruleId == "mount.too_clean" && this != ORIGINAL && this != WITHOUT_RUNNER
        CollectorId.C11_BEHAVIORAL -> f.ruleId == "automation.instrumented" && this != ORIGINAL && this != WITHOUT_COUNT
        CollectorId.C3_PROPERTY -> independent
        CollectorId.C13_ATTESTATION -> independent && f.ruleId == "attest.software_root_hardware_claim"
        else -> false
    }

    fun project(row: CollectorResult, excluded: List<Finding>): CollectorResult {
        fun remove(f: Finding) = omit(f) || excluded.any { it === f }
        if (row.findings.none(::remove)) return row
        // root.N addresses a finding inside this collector, not the flattened report.
        val meta = row.meta.filterKeys { !it.startsWith("root.") }.toMutableMap()
        val retained = mutableListOf<Finding>()
        row.findings.forEachIndexed { index, finding ->
            if (!remove(finding)) {
                row.meta["root.$index"]?.let { meta["root.${retained.size}"] = it }
                retained += finding
            }
        }
        return row.copy(findings = retained, meta = meta)
    }
}

internal data class RootReplayResult(
    val projection: RootProjection, val score: Int, val conclusive: Boolean,
    val removed: Int, val level: RootCorrelation.Level?, val references: Int,
    val mount: Int, val hidden: Int,
)

// E-062 is defined only for the observed three-reference profile. Pin actual report objects
// so unrelated C1/C2 findings, including other overlays, remain part of the score.
private fun mountRoles(root: RootCorrelation, findings: List<Finding>): Map<MountRole, Finding> {
    require(!root.mountConfirmed && root.mount.size == 2 && root.concealment.isEmpty())
    val pair = root.mount.map { findings[it] }
    val roles = mapOf(
        MountRole.MODULE to pair.single { it.ruleId == "path.hybridmount.module_dir" },
        MountRole.TARGET to pair.single { it.collector == CollectorId.C2_MOUNT && it.raw["mountPoint"] == "/system/etc" },
        MountRole.ART to root.traces.map { findings[it] }.single { it.ruleId.startsWith("mount.art_compiler.") },
    )
    require(roles.values.all { ref -> findings.count { it == ref } == 1 })
    require(root.evidenceIndices.map { findings[it] }.filterNot { it.collector == CollectorId.C3_PROPERTY }
        .toSet() == roles.values.toSet())
    return roles
}

internal fun replayRootEvidence(
    original: DetectionEngine.ScanReport, input: ScanInput, mountReplay: Boolean = false,
): List<RootReplayResult> {
    require(input.tier == original.tier && input.tier != ScanTier.L1)
    require(original.coverage.state != ScanCoverage.State.INCOMPLETE)
    require(original.collectorResults.all { row -> row.findings.all { it.collector == row.collector } })
    val originalRoot = ReportPresenter.present(original).rootCorrelation
    val findings = original.findings
    val references = originalRoot?.evidenceIndices.orEmpty().map { findings[it] }
    val roles = if (mountReplay) mountRoles(requireNotNull(originalRoot), findings) else emptyMap()
    return RootProjection.entries.filter { mountReplay || it.drop.isEmpty() }.map { projection ->
        val excluded = projection.drop.map(roles::getValue)
        val frozen = original.collectorResults.map { source ->
            val row = projection.project(source, excluded)
            object : Collector {
                override val id = row.collector
                override fun collect(input: ScanInput) = row
            }
        }
        val engine = DetectionEngine(frozen, RulesEngine(BundledRuleSet.ruleSet))
        val replay = try {
            engine.scan(input, input.tier, original.extraFindings)
        } finally {
            engine.shutdown()
        }
        check(replay.coverage.collectors == original.coverage.collectors)
        val root = ReportPresenter.present(replay).rootCorrelation
        val rows = replay.findings
        val refs = root?.evidenceIndices.orEmpty().map { rows[it] }
        if (projection == RootProjection.ORIGINAL) {
            check(replay.verdict == original.verdict && root == originalRoot)
        }
        if (!projection.independent) {
            check(refs == references && root?.level == originalRoot?.level)
        } else {
            check(refs.none { it.collector == CollectorId.C3_PROPERTY })
            check(root?.concealment.isNullOrEmpty())
            if (mountReplay) {
                check(rows.none { it in excluded })
                val expected = roles - projection.drop
                val paired = MountRole.MODULE in expected && MountRole.TARGET in expected
                val eligible = if (paired) expected else expected - MountRole.MODULE
                check(refs.size == eligible.size && refs.toSet() == eligible.values.toSet())
                check(root?.mount.orEmpty().size == if (paired) 2 else 0)
                check(root == null || root.level == RootCorrelation.Level.SUSPECTED)
            }
        }
        RootReplayResult(projection, replay.verdict.riskScore, replay.verdict.conclusive,
            findings.size - rows.size, root?.level, refs.size, root?.mount.orEmpty().size,
            root?.concealment.orEmpty().size)
    }
}
