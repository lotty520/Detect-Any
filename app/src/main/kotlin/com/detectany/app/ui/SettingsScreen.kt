package com.detectany.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.FileUpload
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.detectany.app.BuildConfig
import com.detectany.app.R
import com.detectany.core.rules.BundledRuleSet
import com.detectany.data.signature.BundledSignatureDb

@Composable
internal fun SettingsScreen(controller: ScanController, language: AppLanguage, onLanguage: (AppLanguage) -> Unit) {
    val context = LocalContext.current
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) {
            controller.statusLine = context.getString(R.string.import_cancelled)
        } else {
            runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()?.let { controller.importSignature(context, it) }
                ?: run { controller.statusLine = context.getString(R.string.import_failed) }
        }
    }
    val canExport = controller.reports.raw != null
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        var languagesOpen by remember { mutableStateOf(false) }
        Panel {
            ActionRow(Icons.Filled.Language, stringResource(R.string.settings_language),
                stringResource(language.label), true) { languagesOpen = true }
            AppMenu(expanded = languagesOpen, onDismissRequest = { languagesOpen = false }) {
                AppLanguage.entries.forEach { option ->
                    DropdownMenuItem(
                        text = { WithLanguage(if (option == AppLanguage.SYSTEM) language else option) {
                            Text(stringResource(option.label))
                        } },
                        trailingIcon = { if (option == language) Icon(Icons.Filled.Check, null) },
                        onClick = { languagesOpen = false; onLanguage(option) },
                    )
                }
            }
        }
        SectionHeader(stringResource(R.string.settings_data))
        Panel {
            ActionRow(Icons.Filled.FileDownload, stringResource(R.string.settings_export),
                stringResource(if (canExport) R.string.export_ready else R.string.export_disabled), canExport,
                Modifier.testTag("export_report")) {
                controller.statusLine = controller.exportReport(context)
            }
            HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.onSurface.copy(alpha = .08f))
            ActionRow(Icons.Filled.FileUpload, stringResource(R.string.settings_import), stringResource(R.string.import_format), true) {
                importLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
            }
        }
        SectionHeader(stringResource(R.string.settings_about))
        Panel {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                ValueRow(stringResource(R.string.app_name), BuildConfig.VERSION_NAME)
                ValueRow(stringResource(R.string.database), "v${controller.signatureDbVersion}")
                ValueRow(stringResource(R.string.bundled_database), "v${BundledSignatureDb.db.version}")
                ValueRow(stringResource(R.string.rules), "v${BundledRuleSet.ruleSet.version}")
                ValueRow(stringResource(R.string.online_updates), stringResource(if (BuildConfig.DA_SIGNATURE_UPDATE_URL.isNotBlank())
                    R.string.channel_on else R.string.channel_off))
            }
        }
        SectionHeader(stringResource(R.string.settings_boundaries))
        Panel {
            val topics = listOf(
                R.string.boundary_kpm to R.string.boundary_kpm_desc,
                R.string.boundary_susfs to R.string.boundary_susfs_desc,
                R.string.boundary_prob to R.string.boundary_prob_desc,
                R.string.boundary_api24 to R.string.boundary_api24_desc,
                R.string.targets_title to R.string.settings_targets,
            )
            topics.forEachIndexed { index, (title, body) ->
                var open by rememberSaveable { mutableStateOf(false) }
                if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.onSurface.copy(alpha = .08f))
                DisclosureHeader(stringResource(title), null, open, { open = !open })
                if (open) Text(stringResource(body), Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun ActionRow(
    icon: ImageVector, title: String, description: String, enabled: Boolean,
    modifier: Modifier = Modifier, action: () -> Unit,
) {
    Row(modifier.fillMaxWidth().clickable(enabled, role = Role.Button, onClick = action).padding(16.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.alpha(if (enabled) 1f else .45f))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.alpha(if (enabled) 1f else .6f))
            Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (enabled) ForwardIcon()
    }
}
