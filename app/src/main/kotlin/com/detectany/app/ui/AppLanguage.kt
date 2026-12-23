package com.detectany.app.ui

import android.content.res.Configuration
import android.view.ContextThemeWrapper
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import com.detectany.app.R
import java.util.Locale

internal enum class AppLanguage(val tag: String, val label: Int) {
    SYSTEM("", R.string.language_system),
    SIMPLIFIED_CHINESE("zh-Hans-CN", R.string.language_chinese),
    ENGLISH("en", R.string.language_english),
}

internal val LocalAppLanguage = staticCompositionLocalOf { AppLanguage.SYSTEM }

/** Scope the override to Compose. The SDK, scan session and device locale are unchanged. */
@Composable
internal fun WithLanguage(language: AppLanguage, content: @Composable () -> Unit) {
    val base = LocalContext.current
    val current = LocalConfiguration.current
    val config = remember(current, language) {
        Configuration(current).apply {
            if (language != AppLanguage.SYSTEM) setLocale(Locale.forLanguageTag(language.tag))
        }
    }
    val localized = remember(base, config) {
        if (language == AppLanguage.SYSTEM) base
        else ContextThemeWrapper(base, R.style.Theme_DetectAny).apply { applyOverrideConfiguration(config) }
    }
    CompositionLocalProvider(LocalConfiguration provides config, LocalContext provides localized,
        LocalAppLanguage provides language, content = content)
}

/** Popups have their own Android window. Restore the chosen UI locale inside it. */
@Composable
internal fun AppMenu(
    expanded: Boolean, onDismissRequest: () -> Unit,
    content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit,
) {
    val language = LocalAppLanguage.current
    androidx.compose.material3.DropdownMenu(expanded = expanded, onDismissRequest = onDismissRequest) {
        WithLanguage(language) { content() }
    }
}
