package com.detectany.sdk.internal

import android.content.Context
import com.detectany.core.nativeplatform.ProcSelfReads
import com.detectany.core.nativeplatform.views.DeviceViews
import com.detectany.core.nativeplatform.views.NetworkView
import com.detectany.core.nativeplatform.views.ServiceViews
import com.detectany.core.nativeplatform.views.networkView
import com.detectany.protocol.platformtrial.PostureSample
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.LocalServiceTargets

internal class PostureReader(private val app: Context, private val table: LocalServiceTargets,
                             private val includeServices: Boolean = true) : FullCollectorSdk.ConfiguredReader {
    override val configuration get() = table.configuration

    override fun read(): FullCollectorSdk.Snapshot {
        val network = networkView(app)
        val services = if (includeServices) services(table, { ServiceViews.settings(app) }, { ServiceViews.profiles(app) })
            else Services(true)
        val argv = ProcSelfReads.argv0().startsWith("instr:", true)
        val thread = ProcSelfReads.threadComms().any(ServiceViews::isInstrumentationThread)
        val custom = DeviceViews.readInstrumentationClass() != null
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        val sim = DeviceViews.sim(app)
        val battery = DeviceViews.battery(app)
        return encode(network, services, thread, argv, custom, sim, battery, DeviceViews.region(app))
    }

    class Services(val unavailable: Boolean, val masks: List<Int> = emptyList(),
                   val groups: List<Int> = emptyList(), val domains: List<Int> = emptyList())

    companion object {
        private val proxyOrder = listOf("HTTP", "HTTPS", "SOCKS", "DEFAULT", "LINK", "PAC", "GLOBAL")

        fun services(table: LocalServiceTargets, settings: () -> String?,
                     profiles: () -> Map<String, ServiceViews.Profile>): Services {
            val raw = try {
                settings()
            } catch (_: RuntimeException) {
                return Services(true)
            }
            require((raw?.length ?: 0) <= 65536)
            val enabled = ServiceViews.enabled(raw, table.allowed)
            if (enabled.isEmpty()) return Services(false)
            val descriptions = try {
                profiles()
            } catch (_: RuntimeException) {
                emptyMap()
            }
            val names = mutableListOf<String>()
            val masks = mutableListOf<Int>()
            for (service in enabled) {
                val profile = descriptions[service]
                if (table.allowed.isEmpty() && profile?.systemApp == true) continue
                require(masks.size < 64)
                val known = ServiceViews.isKnownAutomation(service, table.known, table.markers)
                masks.add(ServiceViews.mask(known, profile?.capabilities, profile?.canTakeScreenshot))
                names.add(service.substringBefore('/').lowercase())
            }
            // Wire groups are one-based first positions, not hashes or dense identifiers.
            fun groups(keys: List<String>) = keys.map { keys.indexOf(it) + 1 }
            return Services(false, masks, groups(names), groups(names.map { it.substringAfterLast('.') }))
        }

        fun encode(network: NetworkView, services: Services, thread: Boolean, argv: Boolean, custom: Boolean,
                   sim: DeviceViews.Sim, battery: DeviceViews.Battery?, region: DeviceViews.Region?)
            : FullCollectorSdk.Snapshot {
            val power = battery?.takeIf { it.present }
            val level = power?.level?.takeIf { it >= 0 }
            require(level == null || level <= 100)
            require(sim.states.size <= 64)
            val bytes = PostureSample.newBuilder().setVersion(1)
                .setVpn(reading(network.vpnActive)).setAlwaysOn(reading(network.alwaysOn))
                .setProxies(network.sources.fold(0) { bits, source ->
                    val index = proxyOrder.indexOf(source.name)
                    check(index >= 0)
                    bits or (1 shl index)
                })
                .setIncomplete(network.incomplete).setSettingsUnavailable(services.unavailable)
                .addAllServices(services.masks)
                .setInstrumentationThread(thread).setArgv(argv).setCustomClass(custom)
                .setTelephony(reading(sim.available)).setModems(sim.states.size)
                .setLoaded(sim.loaded).setAbsent(sim.absent)
                .setSimBlank(sim.loaded > 0 && sim.simIso.isBlank())
                .setNetworkBlank(sim.loaded > 0 && sim.networkIso.isBlank())
                .setOperatorBlank(sim.loaded > 0 && sim.operatorBlank)
                .setCountriesDiffer(sim.loaded > 0 && sim.differ)
                .setZoneDiffers(reading(region?.differs)).setLocaleDiffers(reading(region?.localeDiffers))
                .setPresent(reading(battery?.present)).setLevelPlusOne(level?.plus(1) ?: 0)
                .setZeroVoltage(power?.voltage == 0).setZeroTemperature(power?.temp == 0)
                .setEmptySupply(reading(power?.emptySupply)).build().toByteArray()
            require(bytes.size <= 512)
            return FullCollectorSdk.Snapshot(bytes, services.groups, services.domains)
        }
    }
}
