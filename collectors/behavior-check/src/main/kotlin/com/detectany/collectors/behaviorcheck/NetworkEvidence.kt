package com.detectany.collectors.behaviorcheck

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

internal enum class ProxySource { HTTP, HTTPS, SOCKS, DEFAULT, LINK, PAC, GLOBAL }

/** FR-101/102: retain coverage and source names only. No endpoint or application identifiers. */
internal class NetworkEvidence(
    val vpnActive: Boolean?,
    val alwaysOn: Boolean?,
    sources: Set<ProxySource>,
    val incomplete: Boolean = false,
    private val linkProxy: ProxySource? = null,
    private val wifi: Boolean? = null,
    additionalWifi: Set<ProxySource> = emptySet(),
) {
    private val wifiProxies = listOf(ProxySource.LINK, ProxySource.PAC).filter { it in additionalWifi }
    val sources = sources + listOfNotNull(linkProxy) + wifiProxies

    fun findings(): List<Finding> = buildList {
        fun signal(id: String, text: String, raw: Map<String, String>) = Finding(
            id, CollectorId.C11_BEHAVIORAL, Confidence.C, Finding.Category.NETWORK_MITM, null, text, raw,
        )
        if (vpnActive == true) {
            add(signal("network.vpn_active", "The app network uses a VPN transport.",
                mapOf("vpn" to "true", "alwaysOnConfigured" to (alwaysOn?.toString() ?: "unknown"))))
        } else if (alwaysOn == true) {
            add(signal("network.vpn_owner", "Always-on VPN is configured. Active routing is unconfirmed.",
                mapOf("alwaysOnConfigured" to "true")))
        }
        if (sources.isNotEmpty()) {
            val globalOnly = sources == setOf(ProxySource.GLOBAL)
            val labels = ProxySource.entries.filter { it in sources }.joinToString(",") { it.name }
            val raw = mutableMapOf("sources" to labels)
            val descriptions = mutableListOf<String>()
            if (linkProxy != null) {
                // A VPN can also advertise the transport of its underlying network.
                val link = when {
                    vpnActive == true -> "VPN"
                    vpnActive == null || wifi == null -> "UNKNOWN"
                    wifi -> "WIFI"
                    else -> "OTHER"
                }
                val pac = linkProxy == ProxySource.PAC
                raw["proxyLink"] = link
                raw["linkProxyType"] = if (pac) "PAC" else "HTTP"
                val kind = if (pac) "Automatic proxy (PAC)" else "HTTP proxy"
                val location = when (link) {
                    "WIFI" -> "Wi-Fi network"
                    "VPN" -> "VPN link"
                    else -> "app network"
                }
                descriptions += "$kind configured on the $location"
            }
            if (wifiProxies.isNotEmpty()) {
                val types = wifiProxies.map { if (it == ProxySource.PAC) "PAC" else "HTTP" }
                raw["additionalWifiProxyTypes"] = types.joinToString(",")
                descriptions += "Separate Wi-Fi proxy configured (${types.joinToString(", ")})"
            }
            if (descriptions.isEmpty()) {
                descriptions += if (globalOnly) "Global proxy configured" else "Proxy configured ($labels)"
            }
            add(signal(if (globalOnly) "network.global_proxy_set" else "network.proxy_set",
                descriptions.joinToString(". ", postfix = ". Traffic interception is unconfirmed."), raw))
        }
    }
}

internal fun configuredProxy(host: String?, port: String?): Boolean {
    val value = host?.trim().orEmpty()
    if (value.isEmpty() || value.equals("none", true) || value.equals("null", true) || value == ":0" ||
        value.any { it.isWhitespace() || it == '/' || it == '@' }) return false
    // Java properties can use a default port, but an explicit invalid port disables the observation.
    if (port == null) return true
    val number = port.trim()
    return number.length in 1..5 && number.all { it in '0'..'9' } && number.toInt() in 1..65535
}

internal fun globalProxyConfigured(setting: String?): Boolean {
    val endpoint = setting?.substringBefore(',')?.trim().orEmpty()
    val host = endpoint.substringBeforeLast(':', "")
    if (':' in host && !(host.startsWith('[') && host.endsWith(']'))) return false
    return configuredProxy(host, endpoint.substringAfterLast(':', ""))
}

internal fun platformProxy(host: String?, port: Int, hasPac: Boolean, source: ProxySource): ProxySource? = when {
    hasPac -> ProxySource.PAC
    configuredProxy(host, port.toString()) -> source
    else -> null
}

internal fun processProxies(property: (String) -> String?): Set<ProxySource> = buildSet {
    for ((source, prefix) in listOf(
        ProxySource.HTTP to "http.proxy", ProxySource.HTTPS to "https.proxy", ProxySource.SOCKS to "socksProxy",
    )) {
        if (configuredProxy(property(prefix + "Host"), property(prefix + "Port"))) add(source)
    }
}
