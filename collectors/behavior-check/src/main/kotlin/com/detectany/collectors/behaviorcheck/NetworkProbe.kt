package com.detectany.collectors.behaviorcheck

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.ProxyInfo
import android.provider.Settings

/** Sample the app network once. No connections, PAC downloads or changes to process routing. */
internal fun networkEvidence(context: Context): NetworkEvidence {
    var incomplete = false
    fun <T> read(optional: Boolean = false, block: () -> T): T? = try {
        block()
    } catch (_: RuntimeException) {
        // OEM settings providers can restrict one view independently of the others.
        if (!optional) incomplete = true
        null
    }

    val sources = processProxies { key -> read { System.getProperty(key) } }.toMutableSet()
    val cm = read { context.getSystemService(ConnectivityManager::class.java) }
    if (cm == null) incomplete = true
    val network = read { cm?.boundNetworkForProcess } ?: read { cm?.activeNetwork }
    val capabilities = if (cm != null && network != null) {
        read { cm.getNetworkCapabilities(network) }
            .also { if (it == null) incomplete = true }
    } else null
    val vpn = read { capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }

    fun observe(proxy: ProxyInfo?, source: ProxySource): ProxySource? {
        if (proxy == null) return null
        val hasPac = !proxy.pacFileUrl?.toString().isNullOrBlank()
        return platformProxy(proxy.host, proxy.port, hasPac, source)
    }
    read { observe(cm?.defaultProxy, ProxySource.DEFAULT) }?.let(sources::add)
    // Only LinkProperties refers to the exact network sampled above.
    val linkProxy = if (cm != null && network != null) {
        val link = read { cm.getLinkProperties(network) }
        if (link == null) incomplete = true
        read { observe(link?.httpProxy, ProxySource.LINK) }
    } else null
    val wifiProxies = mutableSetOf<ProxySource>()
    if (vpn == true && cm != null) {
        // One snapshot per scan. Never attribute a VPN's own Wi-Fi transport to a second link.
        @Suppress("DEPRECATION")
        val visible = read { cm.allNetworks }.orEmpty()
        for (other in visible) {
            if (other == network) continue
            read {
                val caps = cm.getNetworkCapabilities(other) ?: return@read null
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return@read null
                observe(cm.getLinkProperties(other)?.httpProxy, ProxySource.LINK)
            }?.let(wifiProxies::add)
        }
    }
    val global = read(optional = true) {
        Settings.Global.getString(context.contentResolver, Settings.Global.HTTP_PROXY)
    }
    if (globalProxyConfigured(global)) sources.add(ProxySource.GLOBAL)
    val alwaysOn = read(optional = true) {
        val owner = Settings.Secure.getString(context.contentResolver, "always_on_vpn_app")?.trim()
        !owner.isNullOrEmpty() && owner != context.packageName && owner != "none" && owner != "null"
    }
    return NetworkEvidence(
        vpnActive = vpn,
        alwaysOn = alwaysOn,
        sources = sources,
        linkProxy = linkProxy,
        additionalWifi = wifiProxies,
        wifi = read { capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) },
        incomplete = incomplete,
    )
}
