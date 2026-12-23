package com.detectany.app.ui

import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.runtime.remember
import androidx.compose.animation.core.Animatable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.detectany.app.R
import com.detectany.core.engine.ScanCoverage
import com.detectany.feature.report.ReportModel
import com.detectany.feature.report.RiskRating
import com.detectany.feature.report.RiskSummary
import com.detectany.app.ui.theme.LocalSeverityColors
import com.detectany.app.ui.theme.SeverityColors

/** Use theme colors with separate contrast for light and dark modes. */
@Composable
fun severityColors(): SeverityColors = LocalSeverityColors.current

/** Animate only the arc. The actual score remains readable throughout. */
@Composable
fun ScoreGauge(summary: RiskSummary, partial: Boolean, modifier: Modifier = Modifier) {
    val arc = remember { Animatable(0f) }
    LaunchedEffect(summary.score) { arc.animateTo(summary.score.coerceIn(0, 100) / 100f, tween(650)) }
    val sev = severityColors()
    val (color, rating) = when (summary.rating) {
        RiskRating.HIGH -> sev.critical to R.string.risk_high
        RiskRating.MEDIUM -> sev.warning to R.string.risk_medium
        RiskRating.LOW -> (if (partial) sev.warning else sev.clean) to R.string.risk_low
        RiskRating.INSUFFICIENT -> sev.warning to R.string.risk_insufficient
    }
    val track = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.09f)
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        Box(Modifier.size(104.dp), contentAlignment = Alignment.Center) {
            Canvas(Modifier.fillMaxSize()) {
                val stroke = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round)
                val inset = stroke.width / 2
                val bounds = Size(size.width - stroke.width, size.height - stroke.width)
                drawArc(track, 130f, 280f, false, Offset(inset, inset), bounds, style = stroke)
                if (arc.value > 0f) drawArc(color, 130f, 280f * arc.value, false,
                    Offset(inset, inset), bounds, style = stroke)
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                val scale = LocalDensity.current.fontScale.coerceAtLeast(1f)
                Text(summary.score.toString(), style = MaterialTheme.typography.headlineMedium,
                    fontSize = 34.sp / scale, lineHeight = 38.sp / scale, fontWeight = FontWeight.Bold)
                Text("/ 100", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(R.string.risk_score), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(stringResource(rating), color = color, style = MaterialTheme.typography.headlineSmall)
            Text(stringResource(if (summary.conclusive) R.string.verdict_detected else R.string.verdict_inconclusive),
                style = MaterialTheme.typography.bodyMedium)
        }
    }
}

internal fun gradeLabel(grade: String) = when (grade) {
    "STRONG" -> R.string.grade_strong
    "MED" -> R.string.grade_med
    else -> R.string.grade_weak
}

/** Evidence grade badge. */
@Composable
fun ConfidenceBadge(label: String, modifier: Modifier = Modifier) {
    val sev = severityColors()
    val color = when (label) {
        "STRONG" -> sev.critical
        "MED" -> sev.warning
        else -> sev.watch
    }
    Text(
        stringResource(gradeLabel(label)),
        color = color,
        style = MaterialTheme.typography.labelSmall,
        modifier = modifier
            .background(color.copy(alpha = 0.09f), MaterialTheme.shapes.extraSmall)
            .padding(horizontal = 7.dp, vertical = 2.dp),
    )
}

@Composable
internal fun CoverageNotice(model: ReportModel, modifier: Modifier = Modifier) {
    val state = model.coverage.state
    val label = when (model.emptyState) {
        ScanCoverage.State.COMPLETE -> R.string.clean_no_findings
        ScanCoverage.State.LIMITED -> R.string.limited_empty
        ScanCoverage.State.INCOMPLETE -> R.string.incomplete_empty
        null -> when (state) {
            ScanCoverage.State.COMPLETE -> R.string.coverage_complete
            ScanCoverage.State.LIMITED -> R.string.coverage_limited
            ScanCoverage.State.INCOMPLETE -> R.string.coverage_incomplete
        }
    }
    Text(
        "${model.tier} · ${stringResource(label)}",
        modifier = modifier,
        style = MaterialTheme.typography.titleSmall,
        color = if (state == ScanCoverage.State.COMPLETE) MaterialTheme.colorScheme.onSurface else severityColors().warning,
    )
}

/** Collector status badge. */
@Composable
fun StatusChip(status: String, modifier: Modifier = Modifier) {
    val sev = severityColors()
    val (color, label) = when (status) {
        "OK" -> sev.clean to stringResource(R.string.status_ok)
        "DEGRADED" -> sev.warning to stringResource(R.string.status_degraded)
        "MISSING" -> sev.critical to stringResource(R.string.status_missing)
        "INVALID" -> sev.critical to stringResource(R.string.status_invalid)
        else -> sev.critical to stringResource(R.string.status_blocked)
    }
    Text(
        label,
        color = color,
        style = MaterialTheme.typography.labelSmall,
        modifier = modifier
            .background(color.copy(alpha = 0.09f), MaterialTheme.shapes.extraSmall)
            .padding(horizontal = 7.dp, vertical = 2.dp),
    )
}

/** A single quiet surface for related content. */
@Composable
internal fun Panel(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Surface(modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surface) {
        Column { content() }
    }
}

@Composable
internal fun SectionHeader(title: String, trailing: @Composable (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f).semantics { heading() })
        trailing?.invoke()
    }
}

@Composable
internal fun DisclosureHeader(
    title: String, subtitle: String?, expanded: Boolean, onToggle: () -> Unit,
    badge: @Composable (() -> Unit)? = null,
) {
    val state = stringResource(if (expanded) R.string.state_open else R.string.state_closed)
    Row(
        Modifier.fillMaxWidth().semantics { stateDescription = state }
            .clickable(role = Role.Button, onClick = onToggle).heightIn(min = 56.dp)
            .padding(horizontal = 16.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            subtitle?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        badge?.invoke()
        Icon(if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
    }
}

@Composable
internal fun ValueRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(label, modifier = Modifier.weight(1.1f), style = MaterialTheme.typography.bodyMedium)
        Text(value, modifier = Modifier.weight(1f), textAlign = TextAlign.End,
            style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
internal fun ForwardIcon() {
    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null,
        tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
}
