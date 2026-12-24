package com.detectany.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.detectany.app.R
import com.detectany.core.model.CollectorId
import com.detectany.feature.report.ReportModel
import com.detectany.feature.report.RootCorrelation

@Composable
fun EvidenceScreen(controller: ScanController, scrollToThreat: String? = null) {
    val model = controller.reportModel
    if (model == null) {
        EmptyPage(stringResource(controller.emptyTitle(R.string.threats_empty_title)),
            stringResource(R.string.threats_empty_hint))
        return
    }
    key(model, scrollToThreat) { EvidenceList(model, scrollToThreat) }
}

@Composable
internal fun EvidenceList(model: ReportModel, focus: String?) {
    val context = LocalContext.current
    var filter by remember { mutableStateOf<String?>(null) }
    var expanded by remember(filter) { mutableStateOf(focus) }
    var detail by remember { mutableStateOf<Pair<ThreatGroup, ReportModel.FindingView>?>(null) }
    val groups = remember(filter) { model.evidenceGroups(filter, focus) }
    val risks = groups.filterNot { it.key == APP_LIST_GROUP }
    val apps = groups.firstOrNull { it.key == APP_LIST_GROUP }
    val environments = if (filter == null) model.environmentGroups else emptyList()
    val unscoredFirst = focus == APP_LIST_GROUP || environments.any { it.code == focus }
    fun toggle(code: String) { expanded = if (expanded == code) null else code }
    LazyColumn(
        state = key(filter) { rememberLazyListState() },
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
    ) {
        item {
            CoverageNotice(model, Modifier.padding(vertical = 6.dp))
            if (model.findings.isNotEmpty()) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    val count = groups.sumOf { it.findings.size }
                    val riskCount = pluralStringResource(R.plurals.risk_type_count, risks.size, risks.size)
                    val evidenceCount = pluralStringResource(R.plurals.finding_count, count, count)
                    Text("$riskCount · $evidenceCount", Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    GradeFilter(model, filter) { filter = it }
                }
            }
        }
        val root = model.rootCorrelation
        if (filter == null && root != null) item {
            RootSummary(model, root, risks) { group, finding ->
                detail = group to finding
            }
        }
        if (groups.isEmpty() && filter != null) item {
            Panel {
                Column(Modifier.fillMaxWidth().padding(18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(stringResource(R.string.filter_empty), style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = { filter = null }) { Text(stringResource(R.string.clear_filter)) }
                }
            }
        }

        fun androidx.compose.foundation.lazy.LazyListScope.groupRows(rows: List<ThreatGroup>) {
            rows.forEachIndexed { index, group ->
                val open = expanded == group.key
                val title = if (group.key == APP_LIST_GROUP) context.getString(R.string.app_list)
                    else context.riskLabel(group.key, group.name.removePrefix("${group.key} · "))
                val last = index == rows.lastIndex
                item(key = group.key) {
                    val state = stringResource(if (open) R.string.state_open else R.string.state_closed)
                    Surface(shape = rowShape(index == 0, last && !open), color = MaterialTheme.colorScheme.surface) {
                        Column {
                            if (index > 0) RowDivider()
                            Row(Modifier.fillMaxWidth().semantics { stateDescription = state }
                                .clickable(role = Role.Button) { toggle(group.key) }
                                .heightIn(min = 58.dp).padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                if (group.key != APP_LIST_GROUP) {
                                    Text(group.key, fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                                }
                                Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                                Text(group.findings.size.toString(), style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Icon(if (open) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, null,
                                    Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
                if (open) {
                    // Position within this group preserves repeated, equal findings.
                    items(group.findings.size, key = { "${group.key}/$it" }) { position ->
                        val finding = group.findings[position]
                        Surface(shape = rowShape(false, last && position == group.findings.lastIndex),
                            color = MaterialTheme.colorScheme.surface) {
                            Column {
                                if (group.key == APP_LIST_GROUP && position == 0) {
                                    Text(stringResource(R.string.unscored_apps), Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                RowDivider()
                                Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { detail = group to finding }
                                    .heightIn(min = 52.dp).padding(start = 22.dp, end = 16.dp, top = 10.dp, bottom = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    ConfidenceBadge(finding.confidenceLabel)
                                    Text(finding.displayTitle(), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                                    ForwardIcon()
                                }
                            }
                        }
                    }
                }
            }
        }
        fun androidx.compose.foundation.lazy.LazyListScope.unscored() {
            if (apps == null && environments.isEmpty()) return
            item {
                Column(Modifier.padding(top = 12.dp, bottom = 8.dp)) { SectionHeader(stringResource(R.string.not_scored)) }
            }
            val ordered = environments.sortedByDescending { it.code == focus }
            if (apps != null && focus == APP_LIST_GROUP) groupRows(listOf(apps))
            items(ordered, key = { it.code }) { env ->
                Column(Modifier.padding(bottom = 8.dp)) {
                    EnvironmentCard(env, isOpen = expanded == env.code, onToggle = { toggle(env.code) })
                }
            }
            if (apps != null && focus != APP_LIST_GROUP) groupRows(listOf(apps))
        }
        if (unscoredFirst) {
            unscored()
            if (risks.isNotEmpty()) item {
                Column(Modifier.padding(vertical = 10.dp)) { SectionHeader(stringResource(R.string.risk_types, risks.size)) }
            }
        }
        groupRows(risks)
        if (!unscoredFirst) unscored()
        item { Spacer(Modifier.height(12.dp)) }
    }
    detail?.let { (group, finding) -> FindingDetails(group, finding) { detail = null } }
}

@Composable
private fun RootSummary(
    model: ReportModel,
    root: RootCorrelation,
    groups: List<ThreatGroup>,
    inspect: (ThreatGroup, ReportModel.FindingView) -> Unit,
) {
    val (title, explanation) = when (root.level) {
        RootCorrelation.Level.ROOT_AND_HIDE -> R.string.root_hidden to R.string.root_hidden_detail
        RootCorrelation.Level.CONFIRMED -> R.string.root_confirmed to
            if (root.kernel.isEmpty()) R.string.root_mount_confirmed_detail else R.string.root_confirmed_detail
        RootCorrelation.Level.SUSPECTED -> R.string.root_suspected to R.string.root_suspected_detail
    }
    val byIndex = remember(model, groups) {
        val byType = groups.associateBy { it.key }
        buildMap {
            for (type in model.riskTypes) {
                val group = byType[type.code] ?: continue
                type.evidenceIndices.forEach { put(it, group) }
            }
        }
    }
    Panel(Modifier.padding(bottom = 12.dp)) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(stringResource(title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(explanation), style = MaterialTheme.typography.bodyMedium)
            Text(stringResource(R.string.root_score_note), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        for ((label, indices) in listOf(R.string.root_kernel_evidence to root.kernel,
            (if (root.mountConfirmed) R.string.root_mount_confirmed else R.string.root_mount_traces) to root.mount,
            R.string.root_hide_evidence to root.concealment, R.string.root_trace_evidence to root.traces)) {
            if (indices.isEmpty()) continue
            Text(stringResource(label), modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
            for (index in indices) {
                val group = byIndex[index] ?: continue
                val finding = model.findings[index]
                Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { inspect(group, finding) }
                    .heightIn(min = 48.dp).padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(finding.displayTitle(), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    ForwardIcon()
                }
            }
        }
    }
}

private fun rowShape(first: Boolean, last: Boolean): RoundedCornerShape {
    val top = if (first) 18.dp else 0.dp
    val bottom = if (last) 18.dp else 0.dp
    return RoundedCornerShape(top, top, bottom, bottom)
}

@Composable
private fun RowDivider() {
    HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.onSurface.copy(alpha = .08f))
}

@Composable
private fun GradeFilter(model: ReportModel, filter: String?, select: (String?) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { open = true }) {
            Icon(Icons.Filled.FilterList, null, Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text(stringResource(filter?.let(::gradeLabel) ?: R.string.select_grade))
        }
        AppMenu(expanded = open, onDismissRequest = { open = false }) {
            listOf(null to R.string.grade_total, "STRONG" to R.string.filter_strong,
                "MED" to R.string.filter_med, "WEAK" to R.string.filter_weak).forEach { (grade, title) ->
                val count = model.findings.count { grade == null || it.confidenceLabel == grade }
                DropdownMenuItem(
                    text = { Text(stringResource(title, count)) },
                    trailingIcon = { if (filter == grade) Icon(Icons.Filled.Check, null) },
                    onClick = { open = false; select(grade) },
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun FindingDetails(group: ThreatGroup, finding: ReportModel.FindingView, dismiss: () -> Unit) {
    val language = LocalAppLanguage.current
    ModalBottomSheet(onDismissRequest = dismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface) {
        WithLanguage(language) { FindingContent(group, finding, dismiss) }
    }
}

@Composable
private fun FindingContent(group: ThreatGroup, finding: ReportModel.FindingView, dismiss: () -> Unit) {
    val context = LocalContext.current
    val source = CollectorId.entries.firstOrNull { it.name == finding.collector }
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 22.dp, vertical = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(finding.displayTitle(), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            ConfidenceBadge(finding.confidenceLabel)
            IconButton(onClick = dismiss) { Icon(Icons.Filled.Close, stringResource(android.R.string.cancel)) }
        }
        SelectionContainer {
            Column(Modifier.padding(bottom = 24.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (group.desc.isNotBlank() && group.key != APP_LIST_GROUP) {
                    Text(group.desc, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                finding.framework?.takeUnless { group.desc.startsWith("$it ·") }?.let {
                    Text(it, style = MaterialTheme.typography.labelLarge)
                }
                if (finding.detail.isNotBlank()) Text(finding.detail, style = MaterialTheme.typography.bodyMedium)
                HorizontalDivider()
                ValueRow(stringResource(R.string.source), source?.let { stringResource(it.shortName) } ?: finding.collector)
                ValueRow(stringResource(R.string.category), context.categoryName(finding.category))
                Text(stringResource(R.string.rule), style = MaterialTheme.typography.labelMedium)
                Text(finding.ruleId, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                if (finding.raw.isNotEmpty()) {
                    SectionHeader(stringResource(R.string.raw_observations))
                    finding.raw.forEach { (key, value) -> ValueRow(key, value) }
                }
            }
        }
    }
}

@Composable
fun EmptyPage(title: String, hint: String) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Icon(Icons.Filled.ManageSearch, null, Modifier.size(52.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(14.dp))
        Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
        Text(hint, Modifier.padding(top = 6.dp), style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
