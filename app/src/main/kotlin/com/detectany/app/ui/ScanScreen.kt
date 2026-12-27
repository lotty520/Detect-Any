package com.detectany.app.ui

import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.detectany.app.R
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.ScanTier
import com.detectany.feature.report.ReportModel
import com.detectany.feature.report.ScanComparison

@Composable
internal fun ScanController.emptyTitle(default: Int): String = when {
    scanning -> stringResource(R.string.scanning_status)
    failed -> stringResource(R.string.scan_failed)
    receipt != null -> stringResource(R.string.collected_only, checkNotNull(resultTier).name)
    else -> stringResource(default)
}

@Composable
fun ScanScreen(
    controller: ScanController,
    onOpenEvidence: (String?) -> Unit,
    onOpenCapabilities: () -> Unit = {},
) {
    val context = LocalContext.current
    val report = controller.reports.model
    val receipt = controller.receipt
    var tier by rememberSaveable { mutableStateOf(ScanTier.L2) }
    val scroll = rememberScrollState()
    LaunchedEffect(controller.scanning, report) { scroll.scrollTo(0) }
    Column(
        Modifier.fillMaxSize().verticalScroll(scroll).padding(horizontal = 20.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp, if (report == null) Alignment.CenterVertically else Alignment.Top),
    ) {
        if (report == null) {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (receipt == null) RadarGraphic(controller.scanning)
                Text(controller.emptyTitle(R.string.empty_title), textAlign = TextAlign.Center,
                    style = MaterialTheme.typography.headlineMedium)
                if (controller.scanning) {
                    Text(tierLabel(controller.resultTier ?: tier), style = MaterialTheme.typography.titleMedium)
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                } else {
                    if (receipt != null) {
                        Text(stringResource(R.string.collection_stats, receipt.payloads, receipt.planned,
                            receipt.bytes, receipt.collectUs / 1_000), Modifier.testTag("collection_stats_${controller.resultTier}"),
                            textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyLarge)
                    } else if (!controller.collectionOnly(tier)) {
                        Text(stringResource(R.string.scan_subtitle), textAlign = TextAlign.Center,
                            modifier = Modifier.widthIn(max = 310.dp), style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.height(12.dp))
                    TierChooser(tier) { tier = it }
                    Text(tierDescription(tier, controller), textAlign = TextAlign.Center,
                        color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.height(6.dp))
                    StartButton(Modifier.fillMaxWidth()) { controller.runScan(tier) }
                    TextButton(onClick = onOpenCapabilities) { Text(stringResource(R.string.browse_capabilities)) }
                }
            }
        } else {
            ScanSummaryCard(report, onOpenCapabilities)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Box(Modifier.weight(1f)) {
                    var open by remember { mutableStateOf(false) }
                    OutlinedButton(onClick = { open = true }, shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp), contentPadding = PaddingValues(8.dp)) {
                        Text(tierLabel(tier), Modifier.weight(1f, fill = false))
                        Icon(Icons.Filled.ExpandMore, stringResource(R.string.scan_mode))
                    }
                    AppMenu(expanded = open, onDismissRequest = { open = false }) {
                        ScanTier.entries.forEach { mode ->
                            DropdownMenuItem(text = {
                                Column {
                                    Text(tierLabel(mode), style = MaterialTheme.typography.titleSmall)
                                    Text(tierDescription(mode, controller), style = MaterialTheme.typography.bodySmall)
                                }
                            }, onClick = { tier = mode; open = false })
                        }
                    }
                }
                StartButton(Modifier.weight(1.25f)) { controller.runScan(tier) }
            }
            if (controller.collectionOnly(tier)) {
                Text(tierDescription(tier, controller), style = MaterialTheme.typography.bodyMedium)
            }
            ScanNotes(report, controller.reports.comparison)
            if (report.findings.isNotEmpty()) {
                SectionHeader(stringResource(R.string.risk_types, report.riskTypes.size)) {
                    TextButton(onClick = { onOpenEvidence(null) }) {
                        Text(pluralStringResource(R.plurals.view_findings, report.findings.size, report.findings.size))
                    }
                }
                if (report.riskTypes.isNotEmpty()) Panel {
                    report.riskTypes.forEachIndexed { index, type ->
                        ReportLink(context.riskLabel(type.code, type.name), type.code, type.evidenceIndices.size, index > 0) { onOpenEvidence(type.code) }
                    }
                }
            }
            if (report.environmentGroups.isNotEmpty() || report.appListEvidence.isNotEmpty()) {
                SectionHeader(stringResource(R.string.not_scored))
                Panel {
                    report.environmentGroups.forEachIndexed { index, group ->
                        ReportLink(context.observation(group.name), null, group.evidence.size, index > 0) { onOpenEvidence(group.code) }
                    }
                    if (report.appListEvidence.isNotEmpty()) {
                        ReportLink(stringResource(R.string.app_list), null, report.appListEvidence.size, report.environmentGroups.isNotEmpty()) {
                            onOpenEvidence(APP_LIST_GROUP)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RadarGraphic(scanning: Boolean) {
    val primary = MaterialTheme.colorScheme.primary
    val angle = if (scanning) rememberInfiniteTransition(label = "Scan").animateFloat(
        0f, 360f, infiniteRepeatable(tween(1800, easing = LinearEasing)), label = "Sweep"
    ) else null
    Box(Modifier.size(204.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val radius = size.minDimension / 2
            drawCircle(Brush.radialGradient(listOf(primary.copy(alpha = .18f), primary.copy(alpha = 0f)), radius = radius))
            for (ring in listOf(.48f, .7f, .93f)) {
                drawCircle(primary.copy(alpha = .19f), radius * ring, style = Stroke(1.dp.toPx()))
            }
            repeat(60) { tick ->
                rotate(tick * 6f) {
                    val major = tick % 5 == 0
                    drawLine(primary.copy(alpha = if (major) .42f else .2f),
                        Offset(center.x, radius * .07f), Offset(center.x, radius * if (major) .14f else .10f),
                        strokeWidth = 1.dp.toPx())
                }
            }
            rotate(angle?.value ?: 0f) {
                drawArc(Brush.sweepGradient(0f to primary.copy(alpha = 0f), .65f to primary.copy(alpha = 0f),
                    .89f to primary.copy(alpha = .22f), 1f to primary.copy(alpha = 0f)), 235f, 85f,
                    true, Offset(radius * .07f, radius * .07f), size * .93f)
                rotate(50f) { drawLine(primary.copy(alpha = .55f), center, Offset(center.x, radius * .07f), 1.dp.toPx()) }
            }
            listOf(56f to .70f, 222f to .93f, 295f to .48f).forEach { (degrees, ring) ->
                rotate(degrees) { drawCircle(primary, 3.dp.toPx(), Offset(center.x, radius * (1 - ring))) }
            }
        }
        Icon(Icons.Filled.Shield, null, tint = primary, modifier = Modifier.size(62.dp))
    }
}

@Composable
private fun TierChooser(selected: ScanTier, choose: (ScanTier) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().selectableGroup().background(colors.surface, MaterialTheme.shapes.large)
        .padding(5.dp), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        ScanTier.entries.forEach { tier ->
            val active = tier == selected
            Box(Modifier.weight(1f).testTag("tier_${tier.name}").background(if (active) colors.primary.copy(alpha = .12f) else colors.surface,
                    MaterialTheme.shapes.medium)
                .selectable(active, role = Role.RadioButton) { choose(tier) }.heightIn(min = 50.dp).padding(6.dp),
                contentAlignment = Alignment.Center) {
                Text(tierLabel(tier), style = MaterialTheme.typography.titleSmall, textAlign = TextAlign.Center,
                    color = if (active) colors.primary else colors.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun StartButton(modifier: Modifier, scan: () -> Unit) {
    Button(onClick = scan, modifier = modifier.testTag("start_scan").heightIn(min = 52.dp), shape = MaterialTheme.shapes.medium,
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp)) {
        Icon(Icons.Filled.Radar, null, Modifier.size(21.dp))
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.start_scan), fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun tierLabel(tier: ScanTier) = stringResource(when (tier) {
    ScanTier.L1 -> R.string.tier_l1
    ScanTier.L2 -> R.string.tier_l2
    ScanTier.L3 -> R.string.tier_l3
})

/** Offline plans use fixed public tables and do not initialize the local engine. */
@Composable
private fun tierDescription(tier: ScanTier, controller: ScanController): String = when {
    controller.collectionOnly(tier) -> stringResource(R.string.collection_desc)
    tier == ScanTier.L1 -> stringResource(R.string.tier_l1_desc)
    tier == ScanTier.L2 -> stringResource(R.string.tier_l2_desc, controller.signatureDbVersion)
    else -> stringResource(R.string.tier_l3_desc)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ScanSummaryCard(report: ReportModel, browse: () -> Unit) {
    Panel(Modifier.testTag("scan_summary")) {
        ScoreGauge(
            report.summary,
            partial = report.coverage.state != ScanCoverage.State.COMPLETE,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
        )
        HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.onSurface.copy(alpha = .08f))
        FlowRow(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 4.dp, bottom = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                stringResource(R.string.modules_total_ms, report.elapsedMs),
                modifier = Modifier.align(Alignment.CenterVertically).padding(end = 8.dp),
                style = MaterialTheme.typography.titleSmall,
            )
            TextButton(onClick = browse) {
                Text(stringResource(R.string.browse_capabilities))
            }
        }
    }
}

@Composable
private fun ScanNotes(m: ReportModel, comparison: ScanComparison?) {
    val partial = m.coverage.state != ScanCoverage.State.COMPLETE
    Column(Modifier.padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        CoverageNotice(m)
        if (m.screenCoverage?.limited == true) {
            Text(stringResource(R.string.screen_limited), style = MaterialTheme.typography.bodySmall)
        }
        when (comparison) {
            is ScanComparison.Delta -> DeltaCard(comparison, partial)
            is ScanComparison.Unavailable -> Text(stringResource(when (comparison) {
                ScanComparison.Unavailable.DIFFERENT_SCOPE -> R.string.delta_scope
                ScanComparison.Unavailable.PARTIAL_SCAN -> R.string.delta_partial
                ScanComparison.Unavailable.UNKNOWN_SOURCE -> R.string.delta_unknown
            }), style = MaterialTheme.typography.bodySmall)
            null -> Unit
        }
    }
}

@Composable
private fun ReportLink(name: String, code: String?, count: Int, divider: Boolean, open: () -> Unit) {
    if (divider) HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.onSurface.copy(alpha = .08f))
    Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = open).heightIn(min = 54.dp)
        .padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        if (code != null) Text(code, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelMedium)
        Text(name, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
        Text(count.toString(), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        ForwardIcon()
    }
}

@Composable
private fun DeltaCard(d: ScanComparison.Delta, partial: Boolean) {
    val sev = severityColors()
    val color = when {
        d.scoreDiff > 0 -> sev.critical
        d.scoreDiff < 0 && !partial -> sev.clean
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val arrow = when { d.scoreDiff > 0 -> "↑"; d.scoreDiff < 0 -> "↓"; else -> "→" }
    val diffText = if (d.scoreDiff != 0) {
        (if (d.scoreDiff > 0) "+" else "") + d.scoreDiff
    } else {
        stringResource(R.string.delta_no_change)
    }
    Column(
        Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f), MaterialTheme.shapes.small)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            "$arrow ${stringResource(R.string.delta_vs_last)} $diffText",
            color = color,
            style = MaterialTheme.typography.titleSmall,
        )
        if (d.newThreats.isNotEmpty()) {
            Text(
                stringResource(R.string.delta_new, d.newThreats.joinToString(", ")),
                style = MaterialTheme.typography.bodySmall,
                color = sev.critical,
            )
        }
        if (d.goneThreats.isNotEmpty()) {
            Text(
                stringResource(R.string.delta_gone, d.goneThreats.joinToString(", ")),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (d.newThreats.isEmpty() && d.goneThreats.isEmpty()) {
            Text(
                stringResource(R.string.delta_stable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
