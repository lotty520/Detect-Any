package com.detectany.app.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.detectany.app.R
import com.detectany.app.BuildConfig
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorResult
import com.detectany.feature.report.EnvironmentGroup
import com.detectany.feature.report.ScreenCoverage

/**
 * Expand a capability to inspect each collector's status and duration.
 */
@Composable
fun ModulesScreen(controller: ScanController) {
    val report = controller.rawReport
    if (report == null) {
        EmptyPage(
            stringResource(controller.emptyTitle(R.string.modules_empty_title)),
            stringResource(R.string.modules_empty_hint),
        )
        return
    }
    val rows = report.coverage.collectors
    val results = report.collectorResults.associateBy { it.collector }

    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            Text(
                stringResource(
                    R.string.modules_summary,
                    rows.size,
                    rows.count { it.status == ScanCoverage.Status.OK },
                    rows.count { it.status == ScanCoverage.Status.DEGRADED },
                    rows.count { it.status >= ScanCoverage.Status.BLOCKED },
                ),
                style = MaterialTheme.typography.labelLarge,
            )
            Text(
                "${report.tier} · ${stringResource(R.string.modules_total_ms, report.elapsedMs)}",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (!report.coverage.planValid) Text(stringResource(R.string.status_invalid), color = severityColors().critical)
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (BuildConfig.DEBUG) {
                com.detectany.app.IdentityDebug.card(report)?.let { review ->
                    item(key = review.code) { EnvironmentCard(review, initiallyExpanded = true) }
                }
                containerReview(report)?.let { review ->
                    item(key = review.code) { EnvironmentCard(review) }
                }
            }
            controller.reportModel?.screenCoverage?.let { screen ->
                item(key = screen.group.code) { EnvironmentCard(screen.group, screen = screen) }
            }
            items(controller.reportModel?.environmentGroups.orEmpty(), key = { it.code }) { group ->
                EnvironmentCard(group)
            }
            items(CapabilityDomain.entries.filter { domain -> rows.any { it.id in domain.members } }, key = { it.name }) { domain ->
                val members = rows.filter { it.id in domain.members }
                DomainCard(domain, members, members.map { row ->
                    results[row.id]?.takeUnless { row.status == ScanCoverage.Status.INVALID }
                        ?: CollectorResult(row.id, CollectorResult.Status.BLOCKED)
                })
            }
        }
    }
}

@Composable
internal fun EnvironmentCard(
    group: EnvironmentGroup,
    initiallyExpanded: Boolean = false,
    screen: ScreenCoverage? = null,
) {
    var expanded by remember(group, initiallyExpanded) { mutableStateOf(initiallyExpanded) }
    Card(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium) {
        Column(Modifier.animateContentSize().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                Modifier.fillMaxWidth().clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(group.name, style = MaterialTheme.typography.titleMedium)
                    Text("${group.evidence.size} observations · Not scored", style = MaterialTheme.typography.bodySmall)
                }
                Icon(if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, contentDescription = null)
            }
            if (expanded) {
                if (screen == null) {
                    for ((label, value) in group.evidence) EnvironmentRow(label, value)
                } else {
                    for ((title, rows) in screen.sections) {
                        Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                        for ((label, value) in rows) EnvironmentRow(label, value)
                        if (title == ScreenCoverage.RECORDING) screen.recordingNote?.let {
                            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                Text(
                    group.note,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun EnvironmentRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(label, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
        Text(
            value,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun DomainCard(domain: CapabilityDomain, rows: List<ScanCoverage.Row>, members: List<CollectorResult>) {
    var expanded by remember { mutableStateOf(false) }
    val sev = severityColors()
    val totalMs = members.sumOf { it.meta["elapsedMs"]?.toLongOrNull() ?: 0L }
    val worstStatus = rows.maxOf { it.status }
    val hitCount = members.sumOf { it.findings.size }

    Card(
        shape = MaterialTheme.shapes.medium,
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(14.dp).animateContentSize()) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded },
            ) {
                Column(Modifier.weight(1f)) {
                    Text(domain.title, style = MaterialTheme.typography.titleSmall)
                    Text(
                        domain.desc,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (hitCount > 0) {
                    Text("$hitCount", style = MaterialTheme.typography.titleSmall, color = sev.critical)
                }
                Text(
                    if (totalMs > 0) "${totalMs}ms" else "—",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                StatusChip(worstStatus.name)
                Icon(
                    if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (expanded) {
                members.zip(rows).forEach { (r, row) ->
                    Row(
                        Modifier.fillMaxWidth().padding(top = 8.dp, start = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(r.collector.shortName, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        val ms = r.meta["elapsedMs"]
                        if (ms != null) {
                            Text(
                                "${ms}ms",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            if (r.findings.isEmpty()) stringResource(R.string.modules_none) else "${r.findings.size}",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (r.findings.isEmpty()) MaterialTheme.colorScheme.onSurfaceVariant else sev.critical,
                        )
                        StatusChip(row.status.name)
                    }
                    val paths = row.paths
                    if (paths != null) {
                        Text(
                            stringResource(
                                R.string.modules_paths, paths.resolved, paths.probed, paths.present,
                                paths.absent, paths.inaccessible, paths.failed,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else if (r.collector != com.detectany.core.model.CollectorId.C12_SCREEN_SHARE &&
                        r.collector != com.detectany.core.model.CollectorId.C11_BEHAVIORAL) r.meta.filterKeys {
                        it !in setOf("elapsedMs", "error") && !it.startsWith("apd.") &&
                            !it.startsWith("user.") && !it.startsWith("av.") && !it.startsWith("ri.") && !it.startsWith("cs.")
                    }.entries.take(3).forEach { (k, v) ->
                        val humanKey = when (k) {
                            "unixGate" -> "socket gate"
                            "probed" -> "paths probed"
                            "count" -> "properties"
                            "mounts" -> "mount entries"
                            "tmpfs" -> "tmpfs mounts"
                            "mappings" -> "memory mappings"
                            "execAnon" -> "anon exec segments"
                            "stdev" -> "st_dev samples"
                            "ksuRet" -> "KSU supercall"
                            "apatchRet" -> "APatch supercall"
                            "apatchNs" -> "APatch latency(ns)"
                            "nativebridgeError" -> "NativeBridge"
                            "ptraceMsg" -> "ptrace residue"
                            "ppid" -> "parent PID"
                            else -> k
                        }
                        Text(
                            "  $humanKey = $v",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    r.meta["error"]?.let {
                        Text(
                            stringResource(R.string.modules_error, row.reason.name),
                            style = MaterialTheme.typography.bodySmall,
                            color = sev.critical,
                        )
                    }
                }
            }
        }
    }
}
