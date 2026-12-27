package com.detectany.core.nativeplatform.views

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.ProxyInfo
import android.provider.Settings

/** Sample the app network once. No connections, PAC downloads or changes to process routing. */
fun networkView(context: Context): NetworkView {
    var incomplete = false
    fun <T> read(optional: Boolean = false, block: () -> T): T? = try {
        block()
    } catch (_: RuntimeException) {
        // OEM settings providers can restrict one view independently of the others.
        if (!optional) incomplete = true
        null
    }

    val sources = processProxies { key -> read { System.getProperty(key) } }.toMutableSet()
    val global = read(optional = true) {
        Settings.Global.getString(context.contentResolver, Settings.Global.HTTP_PROXY)
    }
    if (globalProxyConfigured(global)) sources.add(ProxySource.GLOBAL)
    val alwaysOn = read(optional = true) {
        val owner = Settings.Secure.getString(context.contentResolver, "always_on_vpn_app")?.trim()
        !owner.isNullOrEmpty() && owner != context.packageName && owner != "none" && owner != "null"
    }
    // This library deliberately leaves the normal permission to the host manifest.
    if (context.checkSelfPermission(android.Manifest.permission.ACCESS_NETWORK_STATE) !=
        android.content.pm.PackageManager.PERMISSION_GRANTED) {
        return NetworkView(null, alwaysOn, sources, incomplete = true)
    }
    return connectedView(context, sources, alwaysOn, incomplete)
}

// Only reachable after the host permission check above. Re-check failures per OEM call as well.
@android.annotation.SuppressLint("MissingPermission")
private fun connectedView(context: Context, sources: MutableSet<ProxySource>, alwaysOn: Boolean?,
                          partial: Boolean): NetworkView {
    var incomplete = partial
    fun <T> read(block: () -> T): T? = try {
        block()
    } catch (_: RuntimeException) {
        incomplete = true
        null
    }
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
    return NetworkView(
        vpnActive = vpn,
        alwaysOn = alwaysOn,
        sources = sources,
        linkProxy = linkProxy,
        additionalWifi = wifiProxies,
        wifi = read { capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) },
        incomplete = incomplete,
    )
}

enum class ProxySource { HTTP, HTTPS, SOCKS, DEFAULT, LINK, PAC, GLOBAL }

/** FR-101/102: retain coverage and source names only. No endpoint or application identifiers. */
class NetworkView(
    val vpnActive: Boolean?,
    val alwaysOn: Boolean?,
    sources: Set<ProxySource>,
    val incomplete: Boolean = false,
    val linkProxy: ProxySource? = null,
    val wifi: Boolean? = null,
    additionalWifi: Set<ProxySource> = emptySet(),
) {
    val wifiProxies = listOf(ProxySource.LINK, ProxySource.PAC).filter { it in additionalWifi }
    val sources = sources + listOfNotNull(linkProxy) + wifiProxies
}

fun configuredProxy(host: String?, port: String?): Boolean {
    val value = host?.trim().orEmpty()
    if (value.isEmpty() || value.equals("none", true) || value.equals("null", true) || value == ":0" ||
        value.any { it.isWhitespace() || it == '/' || it == '@' }) return false
    // Java properties can use a default port, but an explicit invalid port disables the observation.
    if (port == null) return true
    val number = port.trim()
    return number.length in 1..5 && number.all { it in '0'..'9' } && number.toInt() in 1..65535
}

fun globalProxyConfigured(setting: String?): Boolean {
    val endpoint = setting?.substringBefore(',')?.trim().orEmpty()
    val host = endpoint.substringBeforeLast(':', "")
    if (':' in host && !(host.startsWith('[') && host.endsWith(']'))) return false
    return configuredProxy(host, endpoint.substringAfterLast(':', ""))
}

fun platformProxy(host: String?, port: Int, hasPac: Boolean, source: ProxySource): ProxySource? = when {
    hasPac -> ProxySource.PAC
    configuredProxy(host, port.toString()) -> source
    else -> null
}

fun processProxies(property: (String) -> String?): Set<ProxySource> = buildSet {
    for ((source, prefix) in listOf(
        ProxySource.HTTP to "http.proxy", ProxySource.HTTPS to "https.proxy", ProxySource.SOCKS to "socksProxy",
    )) {
        if (configuredProxy(property(prefix + "Host"), property(prefix + "Port"))) add(source)
    }
}
