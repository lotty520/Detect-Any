package com.detectany.online

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.view.accessibility.AccessibilityManager
import com.detectany.core.nativeplatform.views.ServiceViews
import com.detectany.protocol.ObservationV4.*
import com.detectany.protocol.VisibleInventory.*
import java.io.IOException
import java.util.TreeMap

/** Per-round observations. Never retain a Context, raw names or exception text across rounds. */
internal class VisibleReadings(
    private val installed: () -> List<Owner>,
    private val configured: () -> String?,
    private val enabled: () -> List<Service>?,
    private val lookup: (String) -> Owner?,
    private val active: () -> Boolean,
    private val nanos: () -> Long = System::nanoTime
) {
    class Owner(val name: String, val flags: Int) {
        val system get() = flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
    }
    class Service(val component: String, val owner: Owner?)

    private inner class Sample(val apps: Boolean, val check: () -> Unit) {
        private val start = nanos()
        private val rows = mutableListOf<Row>()
        private var bytes = 0
        private var flags = 0
        var unknown = 0
        fun flag(bit: Int) { flags = flags or bit }
        fun open(): Boolean {
            check()
            if (!active()) throw IOException("Stopped")
            val allowed = nanos() - start < (if (apps) 500_000_000L else 150_000_000L)
            if (!allowed) flag(TRUNCATED)
            return allowed
        }
        fun append(value: String, discrepancy: Boolean = false): Boolean {
            val data = value.toByteArray()
            if (rows.size >= (if (apps) APPS else SERVICES) || bytes + data.size > BYTES) {
                flag(TRUNCATED)
                return false
            }
            if (discrepancy) flag(DISAGREEMENT)
            bytes += data.size
            rows.add(Row((if (apps) "v" else "s") + rows.size, data))
            return true
        }
        fun finish(): Reading {
            open()
            rows.add(0,Row(if (apps) "apps3" else "services3",
                "3,${unknown.coerceAtMost(99999)},$flags".toByteArray()))
            return Reading(if (flags==0 && unknown==0) State.COMPLETE else State.PARTIAL,rows)
        }
    }

    fun applications(check: () -> Unit): Reading {
        val sample = Sample(true,check)
        if (!sample.open()) return sample.finish()
        val owners = try { installed() } catch (_: SecurityException) {
            return Reading(State.RESTRICTED,emptyList())
        }
        // Examine all duplicate owner records before emitting any identifier.
        val groups = TreeMap<String,Int>()
        for (owner in owners) {
            if (!sample.open()) return sample.finish()
            if (!validPackage(owner.name)) { sample.flag(INVALID); continue }
            val bit = if (owner.system) 1 else 2
            groups[owner.name] = (groups[owner.name] ?: 0) or bit
        }
        for ((name,kind) in groups) {
            if (!sample.open()) break
            if (kind==3) sample.unknown++
            if (kind==2 && !sample.append(name)) break
        }
        return sample.finish()
    }

    private fun canonical(value: String): String? {
        if (value.length > COMPONENT_BYTES) return null
        val pkg = value.substringBefore('/')
        val cls = value.substringAfter('/',"")
        val normalized = pkg + "/" + if (cls.startsWith('.')) pkg + cls else cls
        return normalized.takeIf { validComponent(it) }
    }

    fun services(check: () -> Unit): Reading {
        val sample = Sample(false,check)
        var denied = false
        if (!sample.open()) return sample.finish()
        val settings = try { configured() } catch (_: SecurityException) { denied=true; null }
        if (!sample.open()) return sample.finish()
        val manager = try { enabled() } catch (_: SecurityException) { denied=true; null }
        if (settings == null && manager == null)
            return Reading(if (denied) State.RESTRICTED else State.UNAVAILABLE,emptyList())
        val components = TreeMap<String,Int>()
        val owners = mutableMapOf<String,MutableList<Owner>>()
        if (settings == null) sample.flag(SETTINGS_MISSING)
        else if (settings.isNotEmpty()) {
            val bounded = if (settings.length <= BYTES) settings else {
                sample.flag(TRUNCATED)
                settings.take(BYTES).substringBeforeLast(':',"")
            }
            for (s in bounded.splitToSequence(':')) {
                if (!sample.open()) return sample.finish()
                val key = canonical(s)
                if (key==null) sample.flag(INVALID) else components[key] = 1
            }
        }
        if (manager == null) sample.flag(MANAGER_MISSING)
        else for (service in manager) {
            if (!sample.open()) return sample.finish()
            val key = canonical(service.component)
            if (key==null) { sample.flag(INVALID); continue }
            components[key] = (components[key] ?: 0) or 2
            service.owner?.let { owners.getOrPut(key.substringBefore('/')) { mutableListOf() }.add(it) }
        }
        // A setting alone does not prove enablement. Exclude unresolved and conflicting owners.
        val resolved = mutableMapOf<String,Owner?>()
        for ((key,bits) in components) {
            if (!sample.open()) break
            val pkg = key.substringBefore('/')
            if (pkg !in resolved) {
                val facts = owners[pkg].orEmpty()
                val owner = if (facts.isEmpty()) {
                    try { lookup(pkg) } catch (_: SecurityException) { null }
                } else facts.first().takeIf { first -> facts.all { it.name==pkg && it.system==first.system } }
                resolved[pkg] = owner?.takeIf { it.name==pkg }
            }
            if (!sample.open()) break
            val owner = resolved[pkg]
            if (owner==null) { sample.unknown++; continue }
            if (owner.system) continue
            val source = when (bits) { 1 -> 'S'; 2 -> 'M'; else -> 'B' }
            if (!sample.append("$source:$key",bits!=3 && settings!=null && manager!=null)) break
        }
        return sample.finish()
    }
}

@Suppress("DEPRECATION")
internal fun visibleReadings(app: Context, active: () -> Boolean) = VisibleReadings(
    installed = { app.packageManager.getInstalledApplications(0).map { VisibleReadings.Owner(it.packageName,it.flags) } },
    configured = { ServiceViews.settings(app) },
    enabled = {
        app.getSystemService(AccessibilityManager::class.java)
            ?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)?.map {
                val info = it.resolveInfo?.serviceInfo
                val owner = info?.applicationInfo
                VisibleReadings.Service(if (info==null) it.id.orEmpty() else info.packageName + "/" + info.name,
                    owner?.let { a -> VisibleReadings.Owner(a.packageName,a.flags) })
            }
    },
    lookup = { name ->
        try { app.packageManager.getApplicationInfo(name,0).let { VisibleReadings.Owner(it.packageName,it.flags) } }
        catch (_: PackageManager.NameNotFoundException) { null }
    },
    active = active
)
