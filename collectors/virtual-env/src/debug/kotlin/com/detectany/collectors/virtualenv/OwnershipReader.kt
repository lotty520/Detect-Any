package com.detectany.collectors.virtualenv

import android.app.ActivityManager
import android.app.Application
import android.os.Build
import com.detectany.identity.*
import java.io.FileInputStream
import java.io.InputStream

/** Read only argv[0]. Do not read following arguments or interpret a truncated prefix. */
internal fun processLabel(input: InputStream, budget: FactBudget): Read<String> {
    val bytes = ByteArray(256)
    for (i in bytes.indices) {
        val b = input.read()
        if (b < 0) return Read.missing(ReadState.ERROR)
        if (b == 0) {
            val value = String(bytes, 0, i, Charsets.UTF_8)
            if (value.any { !it.isLetterOrDigit() && it !in "._:" }) return Read.missing(ReadState.ERROR)
            return budget.text(value)
        }
        bytes[i] = b.toByte()
    }
    return Read.missing(ReadState.TRUNCATED)
}

internal class TaskOwners(val top: Read<String>, val base: Read<String>,
                          val topClass: Read<String> = Read.missing(ReadState.ABSENT),
                          val baseClass: Read<String> = Read.missing(ReadState.ABSENT))

internal fun <T> matchedTask(
    id: Int, tasks: List<T>, budget: FactBudget,
    taskId: (T) -> Int, owners: (T) -> TaskOwners,
): Read<TaskOwners> {
    if (id < 0) return Read.missing(ReadState.ABSENT)
    if (tasks.size > 8) return Read.missing(ReadState.TRUNCATED)
    var matched: T? = null
    for (task in tasks) {
        if (budget.timedOut()) return Read.missing(ReadState.TIMEOUT)
        if (taskId(task) != id) continue
        if (matched != null) return Read.missing(ReadState.AMBIGUOUS)
        matched = task
    }
    return matched?.let { Read.of(owners(it)) } ?: Read.missing(ReadState.ABSENT)
}

@Suppress("DEPRECATION")
private fun taskOwners(app: Application, current: Page, budget: FactBudget): Read<TaskOwners> {
    if (Build.VERSION.SDK_INT < 29) return Read.missing(ReadState.UNSUPPORTED)
    // The only live query on the weak page is the token-based task ID. Never access its views.
    val id = current.owner.get()?.taskId ?: return Read.missing(ReadState.CHANGED)
    val tasks = app.getSystemService(ActivityManager::class.java)?.appTasks ?: return Read.missing(ReadState.ABSENT)
    if (tasks.size > 8) return Read.missing(ReadState.TRUNCATED)
    val infos = tasks.map {
        if (budget.timedOut()) return Read.missing(ReadState.TIMEOUT)
        it.taskInfo
    }
    return matchedTask(id, infos, budget, { it.taskId }) {
        TaskOwners(budget.text(it.topActivity?.packageName), budget.text(it.baseActivity?.packageName),
            budget.text(it.topActivity?.className), budget.text(it.baseActivity?.className))
    }
}

internal fun uidRefs(os: Read<Int>, runtime: Read<Int>, info: Read<Int>, installed: Read<Int>,
                     worker: Read<Int>, attribution: Read<Int>, check: ReadState): UidRefs {
    val seen = mutableMapOf<Int, Int>()
    fun id(raw: Read<Int>) = raw.convert { value ->
        if (value < 0) Read.missing(ReadState.ERROR) else Read.of(seen.getOrPut(value) { seen.size + 1 })
    }
    return UidRefs(id(os), id(runtime), id(info), id(installed), id(worker), id(attribution), check)
}

@Suppress("DEPRECATION")
internal fun readOwnership(app: Application, page: Read<Page>, budget: FactBudget, installed: Read<Int>, progress: Progress): OwnershipFacts {
    val target = observe { app.packageName }.convert(budget::text)
    val component = page.convert { it.packageName.resolve().convert(budget::text) }
    val op = if (Build.VERSION.SDK_INT >= 29) observe { app.opPackageName }.convert(budget::text)
        else Read.missing(ReadState.UNSUPPORTED)
    val attribution = if (Build.VERSION.SDK_INT >= 31) observe { app.attributionSource.packageName }.convert(budget::text)
        else Read.missing(ReadState.UNSUPPORTED)
    val process = if (budget.timedOut()) Read.missing(ReadState.TIMEOUT) else observe {
        FileInputStream("/proc/self/cmdline").use { processLabel(it, budget) }
    }.convert { it }
    progress.stage = CaptureStage.TASK
    val task = if (budget.timedOut()) Read.missing(ReadState.TIMEOUT) else page.convert { current ->
        observe { taskOwners(app, current, budget) }.convert { it }
    }
    val refs = if (budget.timedOut() || Build.VERSION.SDK_INT < 28 || android.os.Process.isIsolated()) null else {
        // This dedicated worker never handles inbound Binder calls.
        val worker = observe { android.os.Binder.getCallingUid() }
        val attributionUid = if (Build.VERSION.SDK_INT >= 31) observe { app.attributionSource.uid }
            else Read.missing(ReadState.UNSUPPORTED)
        // Deprecated on Android 11. Already have the package UID from the same PackageInfo.
        val check = if (Build.VERSION.SDK_INT >= 30) Read.missing(ReadState.UNSUPPORTED) else worker.convert { uid -> target.convert { name -> observe {
            app.getSystemService(android.app.AppOpsManager::class.java)?.checkPackage(uid, name)
        } } }
        uidRefs(observe { android.system.Os.getuid() }, observe { android.os.Process.myUid() },
            observe { app.applicationInfo.uid }, installed, worker, attributionUid, check.state)
    }
    return OwnershipFacts(target, component, process, op, attribution, task.convert { it.top }, task.convert { it.base },
        task.convert { it.topClass }, refs, task.convert { it.baseClass })
}
