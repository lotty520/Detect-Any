package com.detectany.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.detectany.app.BuildConfig
import com.detectany.app.R
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorResult
import com.detectany.feature.report.EnvironmentGroup
import com.detectany.feature.report.ScreenCoverage

@Composable
fun ModulesScreen(controller: ScanController) {
    val report = controller.rawReport
    val rows = report?.coverage?.collectors.orEmpty()
    val results = report?.collectorResults.orEmpty().associateBy { it.collector }
    val model = controller.reportModel
    key(report) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (report == null) {
                item {
                    Text(stringResource(controller.emptyTitle(R.string.modules_empty_title)), style = MaterialTheme.typography.titleMedium)
                    Text(stringResource(R.string.modules_hint),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                items(CapabilityDomain.entries, key = { it.name }) { domain ->
                    Panel {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(stringResource(domain.title), style = MaterialTheme.typography.titleSmall)
                            Text(stringResource(domain.desc), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                return@LazyColumn
            }
            item {
                Panel {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("${report.tier} · ${stringResource(R.string.modules_total_ms, report.elapsedMs)}",
                            style = MaterialTheme.typography.titleMedium)
                        Text(pluralStringResource(R.plurals.modules_summary, rows.size, rows.size,
                            rows.count { it.status == ScanCoverage.Status.OK },
                            rows.count { it.status == ScanCoverage.Status.DEGRADED },
                            rows.count { it.status >= ScanCoverage.Status.BLOCKED }),
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (report.traceReadable == false) Text(stringResource(R.string.trace_unknown))
                        if (model?.endpointScope == "DEFAULT_ONLY") Text(stringResource(R.string.endpoint_default_only))
                        if (!report.coverage.planValid) Text(stringResource(R.string.status_invalid), color = severityColors().critical)
                    }
                }
            }
            if (model != null && (model.screenCoverage != null || model.environmentGroups.isNotEmpty())) {
                item { SectionHeader(stringResource(R.string.observations)) }
                model.screenCoverage?.let { screen ->
                    item(key = screen.group.code) { EnvironmentCard(screen.group, screen = screen) }
                }
                items(model.environmentGroups, key = { it.code }) { group -> EnvironmentCard(group) }
            }
            item { SectionHeader(stringResource(R.string.check_areas)) }
            items(CapabilityDomain.entries.filter { domain -> rows.any { it.id in domain.members } }, key = { it.name }) { domain ->
                val members = rows.filter { it.id in domain.members }
                DomainCard(domain, members, members.map { row ->
                    results[row.id]?.takeUnless { row.status == ScanCoverage.Status.INVALID }
                        ?: CollectorResult(row.id, CollectorResult.Status.BLOCKED)
                })
            }
            if (BuildConfig.DEBUG) {
                val identity = com.detectany.app.IdentityDebug.card(report)
                val container = containerReview(report)
                if (identity != null || container != null) item { SectionHeader(stringResource(R.string.diagnostics)) }
                identity?.let { review ->
                    item(key = review.code) { EnvironmentCard(review, initiallyExpanded = true) }
                }
                container?.let { review -> item(key = review.code) { EnvironmentCard(review) } }
            }
        }
    }
}

@Composable
internal fun EnvironmentCard(
    group: EnvironmentGroup,
    initiallyExpanded: Boolean = false,
    screen: ScreenCoverage? = null,
    isOpen: Boolean? = null,
    onToggle: (() -> Unit)? = null,
) {
    val context = LocalContext.current
    var localExpanded by remember(group, initiallyExpanded) { mutableStateOf(initiallyExpanded) }
    val expanded = isOpen ?: localExpanded
    Panel {
        DisclosureHeader(context.observation(group.name),
            pluralStringResource(R.plurals.observation_count, group.evidence.size, group.evidence.size),
            expanded, onToggle ?: { localExpanded = !localExpanded })
        if (expanded) {
            Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = .08f))
                if (screen == null) {
                    for ((label, value) in group.evidence) ValueRow(context.observation(label), context.observationValue(label, value))
                } else {
                    for ((title, rows) in screen.sections) {
                        Text(context.observation(title), Modifier.padding(top = 10.dp), style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.primary)
                        for ((label, value) in rows) ValueRow(context.observation(label), context.observationValue(label, value))
                        if (title == ScreenCoverage.RECORDING) screen.recordingNote?.let {
                            Text(context.observation(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                Text(context.observation(group.note), Modifier.padding(top = 8.dp), style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun DomainCard(domain: CapabilityDomain, rows: List<ScanCoverage.Row>, members: List<CollectorResult>) {
    var expanded by remember { mutableStateOf(false) }
    val sev = severityColors()
    val totalMs = members.sumOf { it.meta["elapsedMs"]?.toLongOrNull() ?: 0L }
    val worstStatus = rows.maxOf { it.status }
    val hitCount = members.sumOf { it.findings.size }
    val timing = if (totalMs > 0) stringResource(R.string.scan_meta, totalMs) else "—"
    val subtitle = if (hitCount > 0) "$timing · " + pluralStringResource(R.plurals.finding_count, hitCount, hitCount) else timing
    Panel {
        DisclosureHeader(stringResource(domain.title), subtitle, expanded, { expanded = !expanded }) { StatusChip(worstStatus.name) }
        if (expanded) {
            Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)) {
                Text(stringResource(domain.desc), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                members.zip(rows).forEach { (r, row) ->
                    Row(Modifier.fillMaxWidth().padding(top = 10.dp, bottom = 5.dp),
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(r.collector.shortName), style = MaterialTheme.typography.bodyMedium)
                            val ms = r.meta["elapsedMs"]?.toLongOrNull()?.let { stringResource(R.string.scan_meta, it) + " · " }.orEmpty()
                            Text(ms + pluralStringResource(R.plurals.finding_count, r.findings.size, r.findings.size), style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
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
                        it !in setOf("elapsedMs", "error", "ppid", "ptraceMsg") && !it.startsWith("apd.") && !it.startsWith("root.") &&
                            !it.startsWith("user.") && !it.startsWith("av.") && !it.startsWith("ri.") && !it.startsWith("cs.")
                    }.entries.take(if (r.collector == com.detectany.core.model.CollectorId.C9_INSTRUMENTATION) 12 else 3).forEach { (k, v) ->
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
