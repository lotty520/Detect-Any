package com.detectany.collectors.behaviorcheck

import com.detectany.core.model.Confidence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NetworkEvidenceTest {
    @Test fun eachProcessSourceWorksIndependently() {
        for ((source, prefix) in mapOf(
            ProxySource.HTTP to "http.proxy", ProxySource.HTTPS to "https.proxy", ProxySource.SOCKS to "socksProxy",
        )) {
            val props = mutableMapOf(prefix + "Host" to "private.invalid")
            assertEquals(setOf(source), processProxies(props::get))
            props[prefix + "Port"] = "8080"
            assertEquals(setOf(source), processProxies(props::get))
            props[prefix + "Port"] = "0"
            assertTrue(processProxies(props::get).isEmpty())
        }
        val input = mapOf("http.proxyPort" to "9000", "https.proxyHost" to "private.invalid",
            "socksProxyHost" to "localhost", "http.proxyHost" to "none")
        assertEquals(setOf(ProxySource.HTTPS, ProxySource.SOCKS), processProxies(input::get))
    }

    @Test fun explicitPortsAndDisabledSettings() {
        for (value in listOf(null, "", "none", ":0", ":80", "none:80", "null:8080", "missing",
            "host:0", "host:65536", "host:x", "host:-1", "host:  ", "http://host:443", "user@host:80",
            "host:100:200", "a b:80", "host:" + "9".repeat(512))) {
            assertFalse(globalProxyConfigured(value), value)
        }
        for (value in listOf("host:80,*.example", " [::1]:65535 ", "127.0.0.1:1")) {
            assertTrue(globalProxyConfigured(value), value)
        }
        assertNull(platformProxy("", 0, false, ProxySource.DEFAULT))
        assertEquals(ProxySource.LINK, platformProxy("host", 8080, false, ProxySource.LINK))
        assertEquals(ProxySource.PAC, platformProxy(null, -1, true, ProxySource.DEFAULT))
        assertEquals(ProxySource.PAC, platformProxy("localhost", 8090, true, ProxySource.LINK))
    }

    @Test fun duplicateViewsAreOneTracePerChannel() {
        val hits = NetworkEvidence(true, true, ProxySource.entries.toSet()).findings()
        assertEquals(listOf("network.vpn_active", "network.proxy_set"), hits.map { it.ruleId })
        assertTrue(hits.all { it.confidence == Confidence.C && it.framework == null })
        assertEquals("true", hits.first().raw["alwaysOnConfigured"])
        assertEquals("HTTP,HTTPS,SOCKS,DEFAULT,LINK,PAC,GLOBAL", hits.last().raw["sources"])
        assertTrue(NetworkEvidence(false, false, emptySet()).findings().isEmpty())
        assertEquals("network.vpn_owner", NetworkEvidence(null, true, emptySet()).findings().single().ruleId)
        assertEquals("network.global_proxy_set",
            NetworkEvidence(false, null, setOf(ProxySource.GLOBAL)).findings().single().ruleId)
    }

    @Test fun wifiHttpProxyIsIndependentOfVpn() {
        val hits = NetworkEvidence(false, false, setOf(ProxySource.HTTP, ProxySource.DEFAULT),
            linkProxy = ProxySource.LINK, wifi = true).findings()
        val proxy = hits.single()
        assertEquals("network.proxy_set", proxy.ruleId)
        assertEquals(Confidence.C, proxy.confidence)
        assertEquals(mapOf("sources" to "HTTP,DEFAULT,LINK", "proxyLink" to "WIFI",
            "linkProxyType" to "HTTP"), proxy.raw)
        assertTrue(proxy.detail.contains("HTTP proxy configured on the Wi-Fi network"))
    }

    @Test fun vpnMayHaveNoProxyOrExposeItsOwnProxyOverWifi() {
        val vpn = NetworkEvidence(true, false, emptySet(), wifi = true).findings()
        assertEquals("network.vpn_active", vpn.single().ruleId)
        for (wifi in listOf(true, false, null)) {
            val hits = NetworkEvidence(true, false, setOf(ProxySource.HTTP, ProxySource.PAC),
                linkProxy = ProxySource.LINK, wifi = wifi).findings()
            assertEquals(listOf("network.vpn_active", "network.proxy_set"), hits.map { it.ruleId })
            assertEquals("VPN", hits.last().raw["proxyLink"])
            assertEquals("HTTP", hits.last().raw["linkProxyType"])
            assertTrue(hits.last().detail.contains("HTTP proxy configured on the VPN link"))
        }
    }

    @Test fun independentWifiAndVpnProxiesKeepOneTraceAndSeparateTypes() {
        val hits = NetworkEvidence(true, null, setOf(ProxySource.DEFAULT, ProxySource.HTTP),
            linkProxy = ProxySource.LINK, wifi = true,
            additionalWifi = setOf(ProxySource.PAC, ProxySource.LINK)).findings()
        assertEquals(listOf("network.vpn_active", "network.proxy_set"), hits.map { it.ruleId })
        val proxy = hits.last()
        assertEquals(Confidence.C, proxy.confidence)
        assertEquals("VPN", proxy.raw["proxyLink"])
        assertEquals("HTTP", proxy.raw["linkProxyType"])
        assertEquals("HTTP,PAC", proxy.raw["additionalWifiProxyTypes"])
        assertEquals("HTTP,DEFAULT,LINK,PAC", proxy.raw["sources"])
        assertTrue(proxy.detail.contains("HTTP proxy configured on the VPN link"))
        assertTrue(proxy.detail.contains("Separate Wi-Fi proxy configured (HTTP, PAC)"))
    }

    @Test fun independentWifiDoesNotImplyVpnLinkProxyAndSurvivesPartialReads() {
        val hits = NetworkEvidence(true, false, emptySet(), incomplete = true,
            additionalWifi = setOf(ProxySource.LINK)).findings()
        assertEquals(listOf("network.vpn_active", "network.proxy_set"), hits.map { it.ruleId })
        assertEquals(mapOf("sources" to "LINK", "additionalWifiProxyTypes" to "HTTP"), hits.last().raw)
        assertFalse("VPN" in hits.last().detail)
        val vpnOnly = NetworkEvidence(true, false, emptySet(), incomplete = true, wifi = true,
            linkProxy = ProxySource.LINK).findings()
        assertFalse("additionalWifiProxyTypes" in vpnOnly.last().raw)
        assertEquals("VPN", vpnOnly.last().raw["proxyLink"])
    }

    @Test fun defaultAndProcessSettingsDoNotProveALinkProxy() {
        for (source in listOf(ProxySource.HTTP, ProxySource.DEFAULT, ProxySource.PAC, ProxySource.GLOBAL)) {
            val hit = NetworkEvidence(true, false, setOf(source), wifi = true).findings().last()
            assertEquals(mapOf("sources" to source.name), hit.raw)
            assertFalse("VPN" in hit.detail || "Wi-Fi" in hit.detail)
        }
        val pac = NetworkEvidence(false, null, emptySet(), linkProxy = ProxySource.PAC, wifi = true)
            .findings().single()
        assertEquals("WIFI", pac.raw["proxyLink"])
        assertEquals("PAC", pac.raw["linkProxyType"])
        assertFalse(pac.detail.contains("HTTP"))
        for ((vpn, expected) in listOf(null to "UNKNOWN", false to "OTHER")) {
            val hit = NetworkEvidence(vpn, null, emptySet(), incomplete = vpn == null,
                linkProxy = ProxySource.LINK, wifi = false).findings().single()
            assertEquals(expected, hit.raw["proxyLink"])
            assertFalse("VPN" in hit.detail || "Wi-Fi" in hit.detail)
        }
    }

    @Test fun restrictedNetworkDoesNotLeakOrEraseProcessEvidence() {
        val sources = processProxies { if (it == "https.proxyHost") "private.invalid" else null }
        val result = NetworkEvidence(null, null, sources, incomplete = true)
        assertEquals("network.proxy_set", result.findings().single().ruleId)
        assertFalse(result.findings().toString().contains("private.invalid"))
    }
}
