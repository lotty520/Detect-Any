package com.detectany.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource as label
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.detectany.app.BuildConfig
import com.detectany.app.R
import com.detectany.app.ScanState
import com.detectany.online.OnlineSdk.Delivery
import com.detectany.online.OnlineSdk.Rating
import com.detectany.online.OnlineSdk.Tier

@Composable
internal fun CheckScreen(tier: Tier, state: ScanState, onSelect: (Tier) -> Unit, onAction: () -> Unit) {
    val scroll = rememberScrollState()
    LaunchedEffect(state) { scroll.scrollTo(0) }
    Scaffold { insets ->
        Column(
            modifier = Modifier.padding(insets).fillMaxSize().verticalScroll(scroll)
                .padding(horizontal = 16.dp).padding(top = 8.dp, bottom = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(Modifier.widthIn(max = 560.dp).fillMaxWidth()) {
                AppHeader()
                Spacer(Modifier.height(14.dp))
                StatusCard(tier, state, onAction)
                when (state) {
                    is ScanState.Complete -> state.receipt.result?.let { result ->
                        Spacer(Modifier.height(14.dp))
                        Panel { ResultDetails(result) }
                    }
                    ScanState.Cancelled -> StatusNote(label(R.string.stopped))
                    ScanState.UpgradeRequired -> StatusNote(label(R.string.upgrade_required))
                    else -> Unit
                }
                SectionTitle(label(R.string.levels))
                Panel {
                    Column(Modifier.selectableGroup()) {
                        for (level in Tier.values()) {
                            if (level != Tier.L1) DividerLine()
                            LevelRow(level, tier == level, enabled = state != ScanState.Waiting,
                                compact = state is ScanState.Complete) { onSelect(level) }
                        }
                    }
                }
                if (state == ScanState.Idle) {
                    Row(Modifier.padding(start = 8.dp, top = 16.dp), verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(painterResource(R.drawable.ic_lock), null, Modifier.size(16.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(label(R.string.consent_body), style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

@Composable
private fun AppHeader() {
    var showAbout by remember { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Text(label(R.string.app_name), Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onSurface)
        Surface(
            onClick = { showAbout = true },
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceVariant,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            Icon(painterResource(R.drawable.ic_info), label(R.string.about),
                modifier = Modifier.size(40.dp).padding(10.dp), tint = MaterialTheme.colorScheme.onSurface)
        }
    }
    if (showAbout) AlertDialog(
        onDismissRequest = { showAbout = false },
        title = { Text(label(R.string.about)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("v${BuildConfig.VERSION_NAME.substringBefore('-')}")
                Text(label(R.string.about_body))
                DataRow(R.drawable.ic_language, label(R.string.sharing), label(R.string.notice))
            }
        },
        confirmButton = { TextButton(onClick = { showAbout = false }) { Text(label(R.string.close)) } },
    )
}

private val Tier.title: Int
    get() = when (this) {
        Tier.L1 -> R.string.level_quick
        Tier.L2 -> R.string.level_full
        Tier.L3 -> R.string.level_deep
    }

@Composable
private fun StatusCard(tier: Tier, state: ScanState, onAction: () -> Unit) {
    val result = (state as? ScanState.Complete)?.receipt?.result
    val waiting = state == ScanState.Waiting
    val headline = when (state) {
        ScanState.Idle -> label(R.string.ready)
        ScanState.Waiting -> label(R.string.scanning)
        ScanState.Cancelled -> label(R.string.cancelled)
        ScanState.Unavailable -> label(R.string.connection)
        ScanState.UpgradeRequired -> label(R.string.update)
        is ScanState.Complete -> when {
            result == null -> label(when (state.receipt.delivery) {
                Delivery.UNKNOWN -> R.string.unknown
                Delivery.REJECTED -> R.string.rejected
                else -> R.string.not_sent
            })
            result.risk == null -> label(R.string.undecided)
            else -> label(R.string.score, result.risk.score)
        }
    }
    val action = when (state) {
        ScanState.Waiting -> R.string.cancel
        ScanState.Idle -> R.string.start
        else -> R.string.review_again
    }
    val colors = MaterialTheme.colorScheme
    val risk = result?.risk
    val (background, foreground) = when {
        risk?.conclusive == true || risk?.rating == Rating.HIGH -> colors.error to colors.onError
        state == ScanState.Idle || waiting -> colors.primary to colors.onPrimary
        else -> colors.secondaryContainer to colors.onSecondaryContainer
    }
    Surface(shape = MaterialTheme.shapes.large, color = background, contentColor = foreground) {
        BoxWithConstraints(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 18.dp)) {
            val stacked = maxWidth < 312.dp || LocalDensity.current.fontScale > 1.1f
            val status = @Composable { modifier: Modifier ->
                Row(modifier, verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (waiting) {
                        CircularProgressIndicator(Modifier.size(36.dp), color = foreground, strokeWidth = 3.dp)
                    } else {
                        Icon(painterResource(R.drawable.ic_shark), null, Modifier.size(36.dp))
                    }
                    Column(Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite }) {
                        val level = result?.tier ?: tier
                        Text(label(R.string.selected_level, level.name, label(level.title)),
                            style = MaterialTheme.typography.labelMedium, color = foreground.copy(alpha = 0.88f))
                        Text(headline, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        risk?.rating?.let {
                            Text(label(when (it) {
                                Rating.LOW -> R.string.low
                                Rating.MEDIUM -> R.string.medium
                                Rating.HIGH -> R.string.high
                            }), style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }
            val button = @Composable { modifier: Modifier ->
                Button(
                    onClick = onAction, modifier = modifier,
                    shape = MaterialTheme.shapes.medium,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.surface, contentColor = colors.onSurface),
                ) { Text(label(action)) }
            }
            if (stacked) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    status(Modifier.fillMaxWidth())
                    button(Modifier.fillMaxWidth())
                }
            } else {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    status(Modifier.weight(1f))
                    button(Modifier)
                }
            }
        }
    }
}

@Composable
private fun StatusNote(note: String) {
    Text(note, Modifier.padding(start = 8.dp, end = 8.dp, top = 12.dp),
        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun SectionTitle(text: String) {
    Text(text, modifier = Modifier.padding(start = 8.dp, top = 20.dp, bottom = 8.dp).semantics { heading() },
        color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.titleSmall)
}

@Composable
private fun Panel(content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) { Column(content = content) }
}

@Composable
internal fun DividerLine() {
    HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
private fun LevelRow(tier: Tier, selected: Boolean, enabled: Boolean, compact: Boolean, select: () -> Unit) {
    val description = when (tier) {
        Tier.L1 -> R.string.quick
        Tier.L2 -> R.string.full
        Tier.L3 -> R.string.deep
    }
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = select)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(Modifier.defaultMinSize(minWidth = 36.dp, minHeight = 36.dp)
            .background(if (selected) colors.primaryContainer else colors.surfaceVariant, MaterialTheme.shapes.small),
            contentAlignment = Alignment.Center) {
            Text(tier.name, style = MaterialTheme.typography.titleSmall,
                color = if (selected) colors.onPrimaryContainer else colors.onSurfaceVariant)
        }
        RowLabels(label(tier.title), if (compact) null else label(description))
        RadioButton(selected = selected, onClick = null, enabled = enabled)
    }
}

@Composable
private fun DataRow(icon: Int, title: String, detail: String) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(painterResource(icon), null,
            Modifier.size(36.dp).background(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.shapes.small)
                .padding(8.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        RowLabels(title, detail)
    }
}

@Composable
private fun RowScope.RowLabels(title: String, detail: String?) {
    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        if (detail != null) Text(detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
