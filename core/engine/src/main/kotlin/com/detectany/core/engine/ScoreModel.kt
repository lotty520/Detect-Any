package com.detectany.core.engine

import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.rules.RuleHit

/**
 * 扫描结论（specs/detection-engine「证据向量输出」）。
 */
data class ScanVerdict(
    val riskScore: Int,
    val conclusive: Boolean,
    val categories: Set<Finding.Category>,
    /** 框架命中分（framework -> 累计权重） */
    val frameworkScores: Map<String, Int>,
    val evidenceVector: List<String>,
    val antiDetectPresent: Boolean,
)

/**
 * 评分模型（任务 4.4，对齐 design.md D4 判定权限）：
 * - 强（A）：单条即可定性（conclusive）
 * - 中（B）：两个不同 ruleId 且证据域不同的 B 才能共振定性
 * - 弱（C）：仅加权，永不定性
 * - anti_detect_present 权重高于普通 root
 */
class ScoreModel(
    private val conclusiveThreshold: Int = 50,
) {

    /**
     * 云手机合围信号集（2026-11-10 第四批）：单条全为 C 级（各自存在合法场景），
     * 但真实硬件同时满足 ≥3 项近乎不可能——容器/云手机在 SIM/电池/传感器三个
     * 独立子系统上同时呈现虚拟形态才能凑齐。
     * 注意：no_telephony 与 sim.all_absent 已在采集器侧用 FEATURE_TELEPHONY 门控，
     * WiFi 平板场景（无电话+无传感器）最多凑 2 项，不触发。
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
        val collector: com.detectany.core.model.CollectorId,
        val ruleId: String,
        val confidence: Confidence,
        val category: Finding.Category,
        val framework: String?,
    )

    fun score(findings: List<Finding>, hits: List<RuleHit>): ScanVerdict {
        // SC-FR-004：计分视图同轮按稳定五元组去重，原始发现由调用方保留用于报告。
        val uniqueFindings = findings.distinctBy {
            EvidenceKey(it.collector, it.ruleId, it.confidence, it.category, it.framework?.takeIf(String::isNotBlank))
        }

        val categories = uniqueFindings.map { it.category }.toSet()
        val antiDetect = Finding.Category.ANTI_DETECT_PRESENT in categories

        // 框架/域得分：A=40（含 anti_detect ×1.5）、B=15、C=5 + 规则权重加成
        val domainScores = mutableMapOf<String, Int>()
        uniqueFindings.forEach { f ->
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

        // SC-FR-005：只允许单 A、不同 ID 且不同类型域的双 B，或三类指定 C 子系统齐全。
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

        // 总分：各域得分开方和（多域共振抬升但不线性爆炸）封顶 100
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
