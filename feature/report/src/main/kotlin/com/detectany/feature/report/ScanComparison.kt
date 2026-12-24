package com.detectany.feature.report

import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorId

/** Omit the delta for incomparable reports so it cannot be mistaken for zero change. */
sealed interface ScanComparison {
    enum class Unavailable : ScanComparison { DIFFERENT_SCOPE, PARTIAL_SCAN, UNKNOWN_SOURCE }

    data class Delta(
        val scoreDiff: Int,
        val newThreats: List<String>,
        val goneThreats: List<String>,
    ) : ScanComparison

    companion object {
        fun compare(previous: ReportModel, current: ReportModel): ScanComparison {
            val before = previous.coverage.collectors
            val after = current.coverage.collectors
            if (previous.tier != current.tier || before.map { it.id } != after.map { it.id }) {
                return Unavailable.DIFFERENT_SCOPE
            }
            val complete = previous.coverage.state == ScanCoverage.State.COMPLETE &&
                current.coverage.state == ScanCoverage.State.COMPLETE
            // Match the same limited channels and path counts. Findings from any limited
            // channel remain ineligible for score or threat deltas below.
            if (!complete && !(before == after && previous.onlyPlatformLimit() && current.onlyPlatformLimit())) {
                return Unavailable.PARTIAL_SCAN
            }

            val reports = listOf(previous, current)
            if (reports.any { it.traceReadable == false } &&
                reports.any { model -> model.riskTypes.any { it.code == "R204" } }) {
                return Unavailable.PARTIAL_SCAN
            }
            if (previous.endpointScope != current.endpointScope &&
                reports.any { model -> model.findings.any { it.ruleId.startsWith("frida.dbus.") } }) {
                return Unavailable.DIFFERENT_SCOPE
            }

            val sources = after.filter { it.status == ScanCoverage.Status.OK }.map { it.id.name }.toSet()
            if (previous.findings.any { it.collector !in sources } || current.findings.any { it.collector !in sources }) {
                return Unavailable.UNKNOWN_SOURCE
            }
            val old = previous.riskTypes.map { it.code }.toSet()
            val now = current.riskTypes.map { it.code }.toSet()
            return Delta(current.riskScore - previous.riskScore, (now - old).toList(), (old - now).toList())
        }

        private fun ReportModel.onlyPlatformLimit() = coverage.state == ScanCoverage.State.LIMITED &&
            coverage.collectors.all {
                it.status == ScanCoverage.Status.OK ||
                    (it.reason == ScanCoverage.Reason.PLATFORM_LIMIT &&
                        (it.id == CollectorId.C1_PATH || it.id == CollectorId.C4_ENDPOINT))
            }
    }
}
