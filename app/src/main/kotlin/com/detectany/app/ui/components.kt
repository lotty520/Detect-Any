package com.detectany.app.ui

import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import com.detectany.app.ui.theme.MonoEmphasis
import com.detectany.app.ui.theme.SeverityColors

/** Use theme colors with separate contrast for light and dark modes. */
@Composable
fun severityColors(): SeverityColors = LocalSeverityColors.current

/** Use the same rating as the exported report, including insufficient coverage. */
@Composable
fun ScoreGauge(summary: RiskSummary, partial: Boolean, modifier: Modifier = Modifier) {
    val animated by animateIntAsState(summary.score, animationSpec = tween(700), label = "score")
    val sev = severityColors()
    val (color, rating) = when (summary.rating) {
        RiskRating.HIGH -> sev.critical to R.string.risk_high
        RiskRating.MEDIUM -> sev.warning to R.string.risk_medium
        RiskRating.LOW -> sev.clean to R.string.risk_low
        RiskRating.INSUFFICIENT -> sev.warning to R.string.risk_insufficient
    }
    val track = MaterialTheme.colorScheme.surfaceVariant
    Column(modifier = modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        BoxWithConstraints(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            val diameter = maxWidth.coerceAtMost(200.dp)
            Box(contentAlignment = Alignment.Center) {
                Canvas(modifier = Modifier.size(diameter)) {
                    val stroke = Stroke(width = size.minDimension * 0.09f, cap = StrokeCap.Round)
                    val inset = stroke.width / 2
                    val arcSize = Size(size.width - inset * 2, size.height - inset * 2)
                    drawArc(
                        color = track,
                        startAngle = 150f, sweepAngle = 240f, useCenter = false,
                        topLeft = Offset(inset, inset),
                        size = arcSize,
                        style = stroke,
                    )
                    drawArc(
                        color = color,
                        startAngle = 150f,
                        sweepAngle = 240f * (animated.coerceIn(0, 100) / 100f),
                        useCenter = false,
                        topLeft = Offset(inset, inset),
                        size = arcSize,
                        style = stroke,
                    )
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    // Scale with the ring diameter and leave space for accessibility font scaling.
                    val density = LocalDensity.current
                    val numeralSp = with(density) { (diameter.toPx() * 0.19f / fontScale).toSp() }
                    Text(
                        "$animated",
                        fontFamily = MonoEmphasis.fontFamily,
                        fontWeight = FontWeight.Bold,
                        fontSize = numeralSp,
                        color = color,
                    )
                    Text(
                        stringResource(rating),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        VerdictBadge(summary.conclusive, partial)
    }
}

/** Verdict badge with a tinted background. */
@Composable
fun VerdictBadge(conclusive: Boolean, partial: Boolean, modifier: Modifier = Modifier) {
    val sev = severityColors()
    val (color, text) = if (conclusive) {
        sev.critical to stringResource(R.string.verdict_detected)
    } else {
        (if (partial) sev.warning else sev.clean) to stringResource(R.string.verdict_inconclusive)
    }
    Text(
        text,
        color = color,
        fontWeight = FontWeight.SemiBold,
        style = MaterialTheme.typography.titleSmall,
        modifier = modifier
            .background(color.copy(alpha = 0.14f), MaterialTheme.shapes.small)
            .padding(horizontal = 16.dp, vertical = 8.dp),
    )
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
        label,
        color = color,
        style = MaterialTheme.typography.labelSmall,
        modifier = modifier
            .background(color.copy(alpha = 0.14f), MaterialTheme.shapes.extraSmall)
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
        "OK" -> sev.clean to "OK"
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
            .background(color.copy(alpha = 0.14f), MaterialTheme.shapes.extraSmall)
            .padding(horizontal = 7.dp, vertical = 2.dp),
    )
}

/** Shared card padding and shape. */
@Composable
fun InfoCard(
    modifier: Modifier = Modifier,
    container: Color = MaterialTheme.colorScheme.surface,
    elevation: androidx.compose.ui.unit.Dp = 1.dp,
    content: @Composable () -> Unit,
) {
    Card(
        shape = MaterialTheme.shapes.medium,
        colors = CardDefaults.cardColors(containerColor = container),
        elevation = CardDefaults.cardElevation(defaultElevation = elevation),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            content()
        }
    }
}

/** Group heading. */
@Composable
fun SectionHeader(title: String, count: Int? = null, trailing: @Composable (() -> Unit)? = null) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
    ) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        if (count != null) {
            Text(
                "$count",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.labelLarge,
                modifier = Modifier
                    .background(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.shapes.extraSmall)
                    .padding(horizontal = 8.dp, vertical = 1.dp),
            )
        }
        Spacer(modifier = Modifier.weight(1f))
        trailing?.invoke()
    }
}
