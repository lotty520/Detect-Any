package com.detectany.collectors.virtualenv

import android.app.Application
import android.content.pm.PackageManager
import android.os.Build
import com.detectany.identity.*

internal fun currentProcess(api: Int, budget: FactBudget, read: () -> String?): Read<String> =
    if (api < 28) Read.missing(ReadState.UNSUPPORTED) else observe(read).convert(budget::text)

internal fun declarations(
    default: Read<String>, budget: FactBudget, count: Int, activityCount: Int,
    read: (Int) -> Declaration,
): ManifestFacts {
    val activities = mutableListOf<Declaration>()
    val others = mutableSetOf<String>()
    var state = if (count > 256) ReadState.TRUNCATED else ReadState.VALUE
    for (i in 0 until minOf(256, count)) {
        if (budget.timedOut()) {
            state = ReadState.TIMEOUT
            break
        }
        val item = observe { read(i) }
        val d = item.value
        if (d == null) {
            state = item.state
            continue
        }
        val bad = listOfNotNull(budget.text(d.process), if (i < activityCount) budget.text(d.name) else null,
            d.aliasTarget?.let(budget::text)).firstOrNull { it.state != ReadState.VALUE }
        if (bad != null) state = bad.state
        else if (i < activityCount) activities.add(d) else others.add(d.process)
    }
    return ManifestFacts(default, state, activities, others)
}

@Suppress("DEPRECATION")
private fun manifest(app: Application, budget: FactBudget, installed: (Read<Int>) -> Unit): ManifestFacts {
    val default = observe { app.applicationInfo.processName }.convert(budget::text)
    if (budget.timedOut()) return ManifestFacts(default, ReadState.TIMEOUT, emptyList(), emptySet())
    val result = observe {
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or PackageManager.MATCH_DISABLED_COMPONENTS
        app.packageManager.getPackageInfo(app.packageName, flags)
    }
    val pkg = result.value ?: return ManifestFacts(default, result.state, emptyList(), emptySet())
    installed(observe { pkg.applicationInfo?.uid })
    val activities = pkg.activities.orEmpty()
    val services = pkg.services.orEmpty()
    val receivers = pkg.receivers.orEmpty()
    val providers = pkg.providers.orEmpty()
    val count = activities.size + services.size + receivers.size + providers.size
    return declarations(default, budget, count, activities.size) { i ->
        if (i < activities.size) {
            val a = activities[i]
            Declaration(a.name, a.processName, a.targetActivity)
        } else {
            val index = i - activities.size
            val process = when {
                index < services.size -> services[index].processName
                index < services.size + receivers.size -> receivers[index - services.size].processName
                else -> providers[index - services.size - receivers.size].processName
            }
            Declaration("", process)
        }
    }
}

internal fun capture(app: Application, page: Read<Page>, tier: Int, budget: FactBudget, progress: Progress): RuntimeFacts {
    progress.stage = CaptureStage.LOADERS
    val graph = readGraph<ClassLoader>(budget, { role ->
        when (role) {
            Role.APP_CLASS -> observe { app.javaClass.classLoader }
            Role.APP_CONTEXT -> observe { app.classLoader }
            Role.PAGE_CLASS -> page.convert { it.defined.resolve() }
            Role.PAGE_CONTEXT -> page.convert { it.context.resolve() }
            Role.SDK -> observe { VirtualEnvCollector::class.java.classLoader }
            Role.SYSTEM -> observe { ClassLoader.getSystemClassLoader() }
            Role.PLATFORM -> observe { Application::class.java.classLoader }
        }
    }, { it.javaClass.name }, { it.parent }, { it.javaClass.classLoader })
    val api = Build.VERSION.SDK_INT
    val process = if (budget.timedOut()) Read.missing(ReadState.TIMEOUT) else currentProcess(api, budget) { if (Build.VERSION.SDK_INT >= 28) Application.getProcessName() else null }
    val component = page.convert { it.component.resolve().convert(budget::text) }
    val actual = page.convert { it.name.resolve().convert(budget::text) }
    var installed: Read<Int> = Read.missing(ReadState.ABSENT)
    progress.stage = CaptureStage.MANIFEST
    val declarations = if (budget.timedOut()) null else observe { manifest(app, budget) { installed = it } }
    progress.stage = CaptureStage.MODULE
    val module = if (budget.timedOut()) Read.missing(ReadState.TIMEOUT) else observe {
        val info = app.applicationInfo
        ModuleReader.collect(observe { ModuleReader.location() }, info.sourceDir, info.splitSourceDirs,
            info.nativeLibraryDir, budget)
    }.convert { it }
    progress.stage = CaptureStage.OWNER
    val state = declarations?.state ?: ReadState.TIMEOUT
    return RuntimeFacts(api, tier, graph, process, actual, component, declarations?.value ?:
        ManifestFacts(Read.missing(state), state, emptyList(), emptySet()), module,
        minor = 1, ownership = if (budget.timedOut()) null else readOwnership(app, page, budget, installed, progress))
}

internal fun RuntimeFacts.discardPage(): RuntimeFacts = RuntimeFacts(api, tier, graph.withoutPage(), process,
    Read.missing(ReadState.CHANGED), Read.missing(ReadState.CHANGED), manifest, module, build, major, minor,
    ownership?.withoutPage())
