package com.detectany.online

import android.content.Context
import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.core.nativeplatform.views.ServiceViews
import com.detectany.core.nativeplatform.views.screen.ServiceState
import com.detectany.core.nativeplatform.views.screen.serviceStates
import com.detectany.protocol.ObservationV4.*
import java.io.IOException

/** Fixed private host inputs. No rule IDs, grades, weights, or remote configuration. */
internal class PackageTable(
    val version: Int, apps: List<Target>, remote: List<String>,
    known: Set<String>, markers: Set<String>, allowed: Set<String>, val directory: String? = null
) {
    class Target(val names: List<String>, val pins: List<String> = emptyList(),
                 val content: List<String> = emptyList())

    val apps = apps.map { Target(it.names.toList(), it.pins.toList(), it.content.toList()) }
    val remote = remote.toList()
    val known = known.toSet()
    val markers = markers.toSet()
    val allowed = allowed.toSet()

    init {
        require(version in 1..999999999 && apps.size <= 64 && remote.size <= 64)
        require(remote.distinct().size == remote.size)
        require(listOf(known, markers, allowed).all { it.size <= 256 && it.all { s -> s.length in 1..256 } })
        val name = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
        require(remote.all { it.length <= 256 && it.matches(name) })
        require(directory == null || apps.any { target -> target.names.any { directory == "/data/data/$it" } })
        for (target in apps) {
            require(target.names.size in 1..64 && target.names.all { it.length <= 256 && it.matches(name) })
            require(target.pins.size <= 64 && target.pins.all { it.matches(Regex("[0-9a-fA-F]{64}")) })
            require(target.content.size <= 64 && target.content.all { it.length in 1..1024 })
        }
    }
}

/** Metadata only, with no traversal or link following. */
private fun directoryState(path: String): Char = try {
    if (android.system.OsConstants.S_ISDIR(android.system.Os.lstat(path).st_mode)) 'D' else 'U'
} catch (error: android.system.ErrnoException) {
    when (error.errno) {
        android.system.OsConstants.ENOENT, android.system.OsConstants.ENOTDIR -> 'N'
        android.system.OsConstants.EACCES, android.system.OsConstants.EPERM -> 'R'
        else -> 'U'
    }
} catch (_: SecurityException) {
    'R'
}

internal class PackageReadings(
    private val table: PackageTable,
    private val query: (String,Boolean) -> AppViews.Visible?,
    private val settings: () -> String?,
    private val profiles: () -> Map<String, ServiceViews.Profile>,
    private val metadata: (String) -> Char = ::directoryState,
    private val content: (String,List<String>,AppViews.Budget) -> Set<String> = AppViews::scan
) {
    constructor(table: PackageTable, app: Context) : this(table,
        { name, signing -> AppViews.query(app.packageManager, name, signing) },
        { ServiceViews.settings(app) }, { ServiceViews.profiles(app) })

    // A denied package has no observable match. Keep the other independent targets.
    private fun visible(name: String, signing: Boolean) = try {
        query(name, signing)
    } catch (_: SecurityException) {
        null
    }

    private fun version() = Row("version", table.version.toString().toByteArray())
    private fun empty() = Reading(State.UNCONFIGURED, emptyList())

    fun applications(check: () -> Unit): Reading {
        if (table.apps.isEmpty()) return empty()
        val rows = mutableListOf(version())
        val budget = AppViews.Budget(128L * 1024 * 1024, check)
        var partial = false
        for ((index, target) in table.apps.withIndex()) {
            val hit = target.names.firstNotNullOfOrNull {
                check()
                visible(it, target.pins.isNotEmpty())
            }
            val value = when {
                hit == null -> "N"
                target.pins.isNotEmpty() -> when {
                    hit.cert == null -> "U"
                    target.pins.any { it.equals(hit.cert, ignoreCase = true) } -> "E"
                    else -> "D"
                }
                target.content.isEmpty() -> "V"
                else -> {
                    check()
                    val path = hit.path
                    val found = try {
                        if (path == null) emptySet() else content(path, target.content, budget)
                    } catch (_: AppViews.Budget.Exhausted) {
                        throw IOException("Content budget")
                    } catch (_: IOException) {
                        check()
                        emptySet()
                    } catch (_: SecurityException) {
                        emptySet()
                    }
                    if (target.content.any { it in found }) "C" else "X"
                }
            }
            if (value in listOf("N", "U", "X")) partial = true
            rows.add(Row("a$index",value.toByteArray()))
        }
        table.directory?.let { path ->
            check()
            val state = metadata(path)
            if (state == 'U' || state == 'R') partial = true
            rows.add(Row("p0",state.toString().toByteArray()))
        }
        check()
        return Reading(if (partial) State.PARTIAL else State.COMPLETE,rows)
    }

    fun services(check: () -> Unit): Reading {
        val automation = table.known.isNotEmpty() || table.markers.isNotEmpty() || table.allowed.isNotEmpty()
        if (!automation && table.remote.isEmpty()) return empty()
        check()
        val raw = try {
            settings()
        } catch (denied: SecurityException) {
            if (table.remote.isEmpty()) throw denied
            // Visible remote packages can still report an unknown service state.
            null
        }
        if ((raw?.length ?: 0) > 65536) throw IOException("Service budget")
        val rows = mutableListOf(version())
        val states = serviceStates(table.remote, raw)
        var partial = !automation || table.remote.isEmpty()
        for ((index, name) in table.remote.withIndex()) {
            check()
            val state = if (visible(name,false) == null) "N" else when (states[index]) {
                ServiceState.ENABLED -> "E"
                ServiceState.UNKNOWN -> "U"
                ServiceState.NOT_LISTED -> "I"
            }
            if (state == "N" || state == "U") partial = true
            rows.add(Row("r$index",state.toByteArray()))
        }
        val enabled = if (automation) ServiceViews.enabled(raw,table.allowed) else emptyList()
        if (enabled.size > 64) throw IOException("Service budget")
        check()
        val info = if (enabled.isNotEmpty() && table.allowed.isEmpty()) profiles() else emptyMap()
        val names = mutableListOf<String>()
        val domains = mutableListOf<String>()
        for (service in enabled) {
            check()
            if (info[service]?.systemApp == true) continue
            val name = service.substringBefore('/').lowercase()
            val domain = name.substringAfterLast('.')
            val bit = if (ServiceViews.isKnownAutomation(service,table.known,table.markers)) 1 else 0
            val index = names.size
            names.add(name)
            domains.add(domain)
            val result = "$bit,${names.indexOf(name)+1},${domains.indexOf(domain)+1}"
            rows.add(Row("s$index",result.toByteArray()))
        }
        check()
        return Reading(if (partial) State.PARTIAL else State.COMPLETE,rows)
    }
}
