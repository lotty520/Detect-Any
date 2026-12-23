package com.detectany.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.ViewModule
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.detectany.app.ui.EvidenceScreen
import com.detectany.app.ui.theme.DetectAnyTheme
import com.detectany.app.ui.ModulesScreen
import com.detectany.app.ui.ScanController
import com.detectany.app.ui.ScanScreen
import com.detectany.app.ui.SettingsScreen
import com.detectany.app.ui.AppLanguage
import com.detectany.app.ui.WithLanguage
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue

class MainActivity : ComponentActivity() {

    /** Remove the recording callback on stop and retain observed state in the monitor. */
    private var screenRecordingHandle: AutoCloseable? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Keep content clear of system bars on older OEM skins.
        this.enableEdgeToEdge()
        // Reuse the application instance across activity recreation.
        val orchestrator = (application as? DetectAnyApp)?.scanOrchestrator ?: ScanOrchestrator(applicationContext)
        // Only debug builds accept a scan trigger without UI input.
        if (BuildConfig.DEBUG) {
            androidx.core.content.ContextCompat.registerReceiver(
                this,
                object : android.content.BroadcastReceiver() {
                    override fun onReceive(context: android.content.Context?, intent: android.content.Intent?) {
                        Thread { orchestrator.scan(com.detectany.core.model.ScanTier.L2) }.start()
                    }
                },
                android.content.IntentFilter("com.detectany.debug.TRIGGER_SCAN"),
                androidx.core.content.ContextCompat.RECEIVER_EXPORTED,
            )
        }
        val preferences = getSharedPreferences("ui", MODE_PRIVATE)
        setContent {
            var language by remember {
                val saved = preferences.getString("language", null)
                mutableStateOf(AppLanguage.entries.firstOrNull { it.tag == saved } ?: AppLanguage.SYSTEM)
            }
            DetectAnyTheme {
                Surface {
                    AppShell(remember { ScanController(orchestrator) }, language) { selected ->
                        language = selected
                        preferences.edit().putString("language", selected.tag).apply()
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        if (android.os.Build.VERSION.SDK_INT >= 35) {
            screenRecordingHandle = com.detectany.collectors.screenshare.ScreenRecordingMonitor
                .register(this, mainExecutor)
        }
    }

    override fun onResume() {
        super.onResume()
        com.detectany.collectors.screenshare.InputEventMonitor.resume(this)
        runCatching { com.detectany.collectors.screenshare.SelfDisplayTracker.update(this) }
    }

    override fun onPause() {
        com.detectany.collectors.screenshare.InputEventMonitor.pause(this)
        com.detectany.collectors.screenshare.SelfDisplayTracker.remove(this)
        super.onPause()
    }

    override fun dispatchTouchEvent(ev: android.view.MotionEvent): Boolean {
        runCatching { com.detectany.collectors.screenshare.InputEventMonitor.onMotionEvent(ev, this) }
        return super.dispatchTouchEvent(ev)
    }

    override fun onStop() {
        com.detectany.collectors.screenshare.InputEventMonitor.reset()
        screenRecordingHandle?.close()
        screenRecordingHandle = null
        super.onStop()
    }
}

private data class Tab(val route: String, val labelRes: Int, val icon: ImageVector)

private val TABS = listOf(
    Tab("scan", R.string.tab_scan, Icons.Filled.Radar),
    Tab("evidence", R.string.tab_threats, Icons.Filled.BugReport),
    Tab("modules", R.string.tab_capabilities, Icons.Filled.ViewModule),
    Tab("settings", R.string.tab_settings, Icons.Filled.Settings),
)

@Composable
internal fun AppShell(
    controller: ScanController,
    language: AppLanguage = AppLanguage.SYSTEM,
    onLanguage: (AppLanguage) -> Unit = {},
) {
    WithLanguage(language) { MainTabs(controller, language, onLanguage) }
}

@OptIn(ExperimentalMaterial3Api::class, androidx.compose.ui.ExperimentalComposeUiApi::class)
@Composable
private fun MainTabs(controller: ScanController, language: AppLanguage, onLanguage: (AppLanguage) -> Unit) {
    val nav = rememberNavController()
    val currentRoute = nav.currentBackStackEntryAsState().value?.destination?.route?.substringBefore('?') ?: "scan"
    val snackbar = remember { androidx.compose.material3.SnackbarHostState() }

    androidx.compose.runtime.LaunchedEffect(controller.statusLine) {
        controller.statusLine?.let {
            snackbar.showSnackbar(it)
            controller.statusLine = null
        }
    }

    val colors = MaterialTheme.colorScheme
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        containerColor = colors.background,
        snackbarHost = { androidx.compose.material3.SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = {
                    val current = TABS.firstOrNull { it.route == currentRoute }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
                        if (currentRoute == "scan") {
                            Icon(Icons.Filled.Shield, null, tint = colors.primary, modifier = Modifier.size(27.dp))
                        }
                        Text(
                            stringResource(if (currentRoute == "scan") R.string.app_name else current?.labelRes ?: R.string.app_name),
                            style = MaterialTheme.typography.titleLarge,
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.background),
            )
        },
        bottomBar = {
            NavigationBar(containerColor = colors.surface, tonalElevation = 0.dp) {
                TABS.forEach { tab ->
                    val selected = currentRoute == tab.route
                    NavigationBarItem(
                        modifier = Modifier.testTag("tab_${tab.route}"),
                        selected = selected,
                        colors = NavigationBarItemDefaults.colors(
                            indicatorColor = colors.primary.copy(alpha = 0.12f),
                            selectedTextColor = colors.primary,
                        ),
                        onClick = {
                            if (selected) return@NavigationBarItem
                            // Prefer the existing back stack, then restore the saved tab.
                            if (!nav.popBackStack(tab.route, inclusive = false)) {
                                navigateTab(nav, tab.route)
                            }
                        },
                        icon = {
                            if (tab.route == "evidence" && controller.hasFindings) {
                                BadgedBox(badge = { Badge { Text("${controller.reportModel?.findings?.size ?: 0}") } }) {
                                    TabIcon(tab, selected)
                                }
                            } else {
                                TabIcon(tab, selected)
                            }
                        },
                        label = {
                            val scale = LocalDensity.current.fontScale
                            Text(stringResource(tab.labelRes), maxLines = 1,
                                style = MaterialTheme.typography.labelMedium,
                                fontSize = (12f / scale.coerceIn(1f, 1.5f)).sp,
                                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                        },
                    )
                }
            }
        },
    ) { inner ->
        Box(Modifier.fillMaxSize().padding(inner), contentAlignment = Alignment.TopCenter) {
            AppNavHost(nav, controller, language, onLanguage, Modifier.widthIn(max = 640.dp).fillMaxSize())
        }
    }

}

@Composable
private fun TabIcon(tab: Tab, selected: Boolean) {
    Icon(
        tab.icon,
        contentDescription = null,
        // Use theme colors for inactive tabs.
        tint = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

/**
 * Save state at the start destination and restore it when switching tabs.
 */
fun navigateTab(nav: NavHostController, route: String) {
    nav.navigate(route) {
        popUpTo(nav.graph.startDestinationId) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }
}

@Composable
private fun AppNavHost(
    nav: NavHostController, controller: ScanController, language: AppLanguage,
    onLanguage: (AppLanguage) -> Unit, modifier: Modifier,
) {
    NavHost(navController = nav, startDestination = "scan", modifier = modifier) {
        composable(
            "scan",
        ) { ScanScreen(controller, onOpenEvidence = { threat ->
            nav.navigate("evidence" + (threat?.let { "?threat=$it" } ?: "")) {
                popUpTo(nav.graph.startDestinationId) { saveState = true }
                launchSingleTop = true
                restoreState = threat == null
            }
        }, onOpenCapabilities = { navigateTab(nav, "modules") }) }
        composable("evidence" + "?threat={threat}", arguments = listOf(androidx.navigation.navArgument("threat") { nullable = true; defaultValue = null })) { entry ->
            EvidenceScreen(controller, scrollToThreat = entry.arguments?.getString("threat"))
        }
        composable("modules") { ModulesScreen(controller) }
        composable("settings") { SettingsScreen(controller, language, onLanguage) }
    }
}
