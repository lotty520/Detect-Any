package com.detectany.collectors.behaviorcheck

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

internal typealias ProxySource = com.detectany.core.nativeplatform.views.ProxySource
internal typealias NetworkEvidence = com.detectany.core.nativeplatform.views.NetworkView

internal fun NetworkEvidence.findings(): List<Finding> = buildList {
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
                wifi == true -> "WIFI"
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
