package com.detectany.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource as label
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.detectany.app.R
import com.detectany.online.OnlineSdk.PolicyCoverage
import com.detectany.online.OnlineSdk.Proof
import com.detectany.online.OnlineSdk.Result
import com.detectany.online.OnlineSdk.Risk
import com.detectany.online.OnlineSdk.RiskCategory

@Composable
internal fun ResultDetails(result: Result) {
    val risk = result.risk
    if (risk != null && (risk.categories.isNotEmpty() || risk.conclusive)) {
        RiskCategories(risk)
        DividerLine()
    }
    result.proof?.let {
        ResultLine(label(R.string.proof), label(it.displayName))
        DividerLine()
    }
    val coverage = result.coverage
    val status = when (result.policyCoverage) {
        PolicyCoverage.COMPLETE -> R.string.complete
        PolicyCoverage.LIMITED -> R.string.limited
        PolicyCoverage.INCOMPLETE -> R.string.incomplete
    }
    val count = if (coverage.planned > 0) label(R.string.coverage_count, coverage.complete, coverage.planned) else null
    ResultLine(label(R.string.coverage), listOfNotNull(count, label(status)).joinToString(" · "))
    if (risk?.score == 0) {
        Text(label(R.string.limits), Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp),
            color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RiskCategories(risk: Risk) {
    val categories = risk.categories
    var expanded by remember(risk) { mutableStateOf(false) }
    FlowRow(
        Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            label(if (risk.conclusive) R.string.conclusive else R.string.categories),
            Modifier.align(Alignment.CenterVertically).padding(end = 8.dp, top = 14.dp, bottom = 14.dp)
                .semantics { heading() },
            style = MaterialTheme.typography.titleSmall,
        )
        if (categories.size > 2) {
            TextButton(onClick = { expanded = !expanded }) {
                Text(if (expanded) label(R.string.less_categories) else label(R.string.more_categories, categories.size))
            }
        }
    }
    if (categories.isEmpty()) return
    FlowRow(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        for (category in if (expanded) categories else categories.take(2)) {
            Text(
                label(category.displayName),
                Modifier.background(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.shapes.small)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ResultLine(title: String, value: String) {
    FlowRow(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(title, Modifier.padding(end = 12.dp), style = MaterialTheme.typography.titleSmall)
        Text(value, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private val Proof.displayName: Int
    get() = when (this) {
        Proof.VERIFIED -> R.string.proof_verified
        Proof.BOOT_UNVERIFIED -> R.string.proof_boot_unverified
        Proof.UNAVAILABLE -> R.string.proof_unavailable
        Proof.UNTRUSTED -> R.string.proof_untrusted
        Proof.REVOKED -> R.string.proof_revoked
        Proof.STATUS_UNKNOWN -> R.string.proof_status_unknown
    }

private val RiskCategory.displayName: Int
    get() = when (this) {
        RiskCategory.ROOT_KERNEL -> R.string.risk_root_kernel
        RiskCategory.ROOT_USERSPACE -> R.string.risk_root_userspace
        RiskCategory.HOOK -> R.string.risk_hook
        RiskCategory.ZYGISK -> R.string.risk_zygisk
        RiskCategory.ATTESTATION_SPOOF -> R.string.risk_attestation_spoof
        RiskCategory.REPACKAGED -> R.string.risk_repackaged
        RiskCategory.ANTI_DETECT_PRESENT -> R.string.risk_anti_detect_present
        RiskCategory.INSTRUMENTATION -> R.string.risk_instrumentation
        RiskCategory.VIRTUAL_ENV -> R.string.risk_virtual_env
        RiskCategory.EMULATOR -> R.string.risk_emulator
        RiskCategory.NETWORK_MITM -> R.string.risk_network_mitm
        RiskCategory.AUTOMATION -> R.string.risk_automation
        RiskCategory.SPEED_HACK -> R.string.risk_speed_hack
        RiskCategory.GPS_SPOOF -> R.string.risk_gps_spoof
        RiskCategory.CAMERA_SPOOF -> R.string.risk_camera_spoof
        RiskCategory.DEVICE_SPOOF -> R.string.risk_device_spoof
        RiskCategory.SIM_ANOMALY -> R.string.risk_sim_anomaly
        RiskCategory.SCREEN_SHARE -> R.string.risk_screen_share
        RiskCategory.REMOTE_CONTROL -> R.string.risk_remote_control
        RiskCategory.OVERLAY_INJECTION -> R.string.risk_overlay_injection
    }
