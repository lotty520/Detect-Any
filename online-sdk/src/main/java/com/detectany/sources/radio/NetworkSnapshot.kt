package com.detectany.sources.radio

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.ProxyInfo
import android.provider.Settings
import com.detectany.sources.Access

/** Read the fixed proxy settings only. Neither hosts, ports, PAC URLs nor package names escape. */
internal class NetworkSnapshot(
    val vpn: PlatformValue<Boolean>,
    val owner: PlatformValue<Boolean>,
    val sources: PlatformValue<String>
) {
    // As in NetworkView, the host owns ACCESS_NETWORK_STATE. Constructed only after
    // checkSelfPermission. Every individual call also handles denial in observe().
    @android.annotation.SuppressLint("MissingPermission")
    private class HostNetwork(private val manager: ConnectivityManager) {
        fun active() = manager.activeNetwork
        fun capabilities(network: android.net.Network) = manager.getNetworkCapabilities(network)
        fun link(network: android.net.Network) = manager.getLinkProperties(network)
        @Suppress("DEPRECATION")
        fun visible() = manager.allNetworks
    }

    companion object {
        fun read(context: Context, check: () -> Unit,
                 property: (String) -> String? = System::getProperty): NetworkSnapshot {
            val found = mutableSetOf<ProxySource>()
            var complete = true
            var successes = 0
            fun <T> part(read: () -> T?): T? {
                val result = observe(check, read)
                if (result.state == Access.AVAILABLE) successes++ else complete = false
                return result.value
            }
            for ((type, key) in listOf(ProxySource.HTTP to "http.proxy", ProxySource.HTTPS to "https.proxy",
                ProxySource.SOCKS to "socksProxy")) {
                part {
                    val host = property(key+"Host")
                    check()
                    configuredProxy(host, property(key+"Port"))
                }?.let { if (it) found.add(type) }
            }
            part {
                globalProxyConfigured(Settings.Global.getString(context.contentResolver, Settings.Global.HTTP_PROXY))
            }?.let { if (it) found.add(ProxySource.GLOBAL) }
            val owner = observe(check) {
                val value = Settings.Secure.getString(context.contentResolver, "always_on_vpn_app")?.trim()
                !value.isNullOrEmpty() && value != context.packageName && value != "none" && value != "null"
            }
            fun proxy(info: ProxyInfo?, type: ProxySource) {
                if (info != null) platformProxy(info.host, info.port,
                    !info.pacFileUrl?.toString().isNullOrBlank(), type)?.let { found.add(it) }
            }
            fun finish(vpn: PlatformValue<Boolean>): NetworkSnapshot {
                val state = when {
                    complete -> Access.AVAILABLE
                    successes > 0 -> Access.PARTIAL
                    else -> Access.UNKNOWN
                }
                val names = found.map { it.name }.sorted().joinToString(",").ifEmpty { "-" }
                return NetworkSnapshot(vpn, owner, PlatformValue(state, names))
            }
            check()
            try {
                if (context.checkSelfPermission(android.Manifest.permission.ACCESS_NETWORK_STATE) !=
                    PackageManager.PERMISSION_GRANTED) {
                    complete = false
                    return finish(PlatformValue(Access.RESTRICTED,null))
                }
                val service = observe(check) { context.getSystemService(ConnectivityManager::class.java) }
                val cm = service.value
                if (cm == null) {
                    complete = false
                    return finish(PlatformValue(service.state,null))
                }
                val permitted = HostNetwork(cm)
                val bound = observe(check) { cm.boundNetworkForProcess }
                val net = if (bound.value != null) bound else observe(check) { permitted.active() }
                if (bound.state == Access.RESTRICTED || bound.state == Access.UNAVAILABLE) complete = false
                val active = net.value
                val vpn = if (active == null) PlatformValue<Boolean>(net.state,null) else observe(check) {
                    permitted.capabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                }
                part { proxy(cm.defaultProxy, ProxySource.DEFAULT) }
                if (active == null || vpn.value == null) complete = false
                fun link(network: android.net.Network) = part {
                    val properties = permitted.link(network) ?: return@part null
                    proxy(properties.httpProxy, ProxySource.LINK)
                }
                if (active != null) link(active)
                if (vpn.value == true) {
                    val networks = part { permitted.visible() }.orEmpty()
                    for (other in networks.distinct()) {
                        if (other == active) continue
                        val caps = part { permitted.capabilities(other) } ?: continue
                        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) link(other)
                    }
                }
                return finish(vpn)
            } catch (_: SecurityException) {
                // An OEM can deny even a permission query. No calls to the manager in that case.
                complete = false
                return finish(PlatformValue(Access.RESTRICTED,null))
            }
        }
    }
}
