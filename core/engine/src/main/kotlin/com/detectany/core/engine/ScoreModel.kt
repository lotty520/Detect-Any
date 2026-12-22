package com.detectany.core.engine

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.rules.RuleHit

/** Installed-app lookups include local package paths and remote support package matches.
 * Enabled services observed through system settings remain direct observations. */
val Finding.isAppListEvidence: Boolean
    get() = when (collector) {
        CollectorId.C5_APP_FINGERPRINT -> true
        CollectorId.C1_PATH -> raw["path"]?.let {
            it.startsWith("/data/data/") || it.startsWith("/data/user/")
        } == true
        CollectorId.C12_SCREEN_SHARE -> ruleId.startsWith("screenshare.remote_desktop.")
        else -> false
    }

/**
 * Return the score, verdict and evidence together.
 */
data class ScanVerdict(
    val riskScore: Int,
    val conclusive: Boolean,
    val categories: Set<Finding.Category>,
    /** Scores grouped by framework. */
    val frameworkScores: Map<String, Int>,
    val evidenceVector: List<String>,
    val antiDetectPresent: Boolean,
)

/**
 * Score independent domains with diminishing returns. Weight anti-detection evidence more heavily.
 */
class ScoreModel(
    private val conclusiveThreshold: Int = 50,
) {

    /**
     * The exceptional C-only rule requires all three subsystems. A device without telephony cannot
     * satisfy the SIM condition.
     */
    private val cloudPhoneSignals = mapOf(
        "sim.all_absent" to CloudPhoneSubsystem.SIM,
        "battery.framework_only" to CloudPhoneSubsystem.BATTERY,
        "battery.zero_temperature" to CloudPhoneSubsystem.BATTERY,
        "battery.level_without_voltage" to CloudPhoneSubsystem.BATTERY,
        "emulator.sensors_absent" to CloudPhoneSubsystem.SENSORS,
    )

    private enum class CloudPhoneSubsystem { SIM, BATTERY, SENSORS }
    private data class EvidenceDomain(val isFramework: Boolean, val value: String)
    private data class EvidenceKey(
        val collector: CollectorId,
        val ruleId: String,
        val confidence: Confidence,
        val category: Finding.Category,
        val framework: String?,
    )

    fun score(findings: List<Finding>, hits: List<RuleHit>): ScanVerdict {
        // SC-FR-004: Deduplicate scoring inputs within the scan and keep original observations for
        // reporting.
        val uniqueFindings = findings.distinctBy {
            EvidenceKey(it.collector, it.ruleId, it.confidence, it.category, it.framework?.takeIf(String::isNotBlank))
        }

        val categories = uniqueFindings.map { it.category }.toSet()
        val antiDetect = Finding.Category.ANTI_DETECT_PRESENT in categories

        // Preserve both observations, but charge the generic mount only without a CA identity.
        fun isCaTrace(f: Finding) = f.collector == CollectorId.C2_MOUNT &&
            f.category == Finding.Category.NETWORK_MITM && f.confidence == Confidence.C
        val namedCa = uniqueFindings.any {
            isCaTrace(it) && !it.framework.isNullOrBlank() && it.ruleId == "system_ca.${it.framework}"
        }

        // Base weights are 40, 15 and 5. Add each rule weight once.
        val domainScores = mutableMapOf<String, Int>()
        uniqueFindings.forEach { f ->
            if (namedCa && isCaTrace(f) && f.framework.isNullOrBlank() &&
                f.ruleId == "mount.system_ca_tmpfs") return@forEach
            val domain = f.framework?.takeIf(String::isNotBlank) ?: f.category.name
            val base = when (f.confidence) {
                Confidence.A -> 40
                Confidence.B -> 15
                Confidence.C -> 5
            }
            val multiplier = if (f.category == Finding.Category.ANTI_DETECT_PRESENT) 1.5 else 1.0
            domainScores.merge(domain, (base * multiplier).toInt(), Int::plus)
        }
        hits.distinctBy { it.rule.id }.forEach { h ->
            val domain = h.rule.framework ?: h.rule.category ?: "generic"
            domainScores.merge(domain, h.rule.weight, Int::plus)
        }

        // SC-FR-005: Require one A, distinct B IDs in separate domains, or all designated C
        // subsystems.
        val conclusive = run {
            if (uniqueFindings.any { it.confidence == Confidence.A }) return@run true
            val independentB = uniqueFindings.asSequence()
                .filter { it.confidence == Confidence.B }
                .map { it.ruleId to evidenceDomain(it) }
                .distinct()
                .toList()
            for (i in independentB.indices) {
                for (j in i + 1 until independentB.size) {
                    if (independentB[i].first != independentB[j].first && independentB[i].second != independentB[j].second) {
                        return@run true
                    }
                }
            }
            uniqueFindings.asSequence()
                .filter { it.confidence == Confidence.C }
                .mapNotNull { cloudPhoneSignals[it.ruleId] }
                .toSet().size == CloudPhoneSubsystem.values().size
        }

        // Sum square roots across domains before scaling and clamping to the verdict range.
        val raw = domainScores.values.sumOf { kotlin.math.sqrt(it.toDouble()) }.toInt() * 2
        val score = raw.coerceAtLeast(0).coerceAtMost(100)
        val conclusiveScore = if (conclusive) score.coerceAtLeast(conclusiveThreshold) else score.coerceAtMost(conclusiveThreshold - 1)

        return ScanVerdict(
            riskScore = conclusiveScore,
            conclusive = conclusive,
            categories = categories,
            frameworkScores = domainScores,
            evidenceVector = uniqueFindings.map { it.ruleId }.distinct(),
            antiDetectPresent = antiDetect,
        )
    }

    private fun evidenceDomain(finding: Finding): EvidenceDomain = finding.framework
        ?.takeIf(String::isNotBlank)
        ?.let { EvidenceDomain(isFramework = true, value = it) }
        ?: EvidenceDomain(isFramework = false, value = finding.category.name)
}
