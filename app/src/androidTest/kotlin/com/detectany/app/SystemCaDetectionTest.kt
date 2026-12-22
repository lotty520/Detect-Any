package com.detectany.app

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.app.ui.evidenceTitle
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SystemCaProfiles
import com.detectany.feature.report.ReportExporter
import com.detectany.feature.report.ReportPresenter
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Pass -e expectedSystemCa reqable or -e expectedSystemCa none on a known fixture. */
class SystemCaDetectionTest {
    /** Observe a real link without overriding process properties or the device route. */
    @Test fun httpProxyLinkMatchesReport() {
        val args = InstrumentationRegistry.getArguments()
        val expected = args.getString("expectedHttpProxyLink")
        assumeTrue(expected != null)
        require(expected == "WIFI" || expected == "VPN")
        val inst = InstrumentationRegistry.getInstrumentation()
        val report = ScanOrchestrator(inst.targetContext).scan(ScanTier.L2)
        val view = ReportPresenter.present(report)
        val proxy = view.findings.single { it.ruleId == "network.proxy_set" }
        assertEquals("WEAK", proxy.confidenceLabel)
        assertEquals(expected, proxy.raw["proxyLink"])
        assertEquals("HTTP", proxy.raw["linkProxyType"])
        val both = args.getString("expectedAdditionalWifi") == "HTTP"
        val keys = mutableSetOf("sources", "proxyLink", "linkProxyType")
        if (both) {
            assertEquals("VPN", expected)
            assertEquals("HTTP", proxy.raw["additionalWifiProxyTypes"])
            assertTrue(proxy.detail.contains("Separate Wi-Fi proxy configured (HTTP)"))
            keys.add("additionalWifiProxyTypes")
        }
        assertEquals(keys, proxy.raw.keys)
        val title = when {
            both -> "HTTP proxy on VPN and Wi-Fi"
            expected == "VPN" -> "HTTP proxy on VPN"
            else -> "HTTP proxy on Wi-Fi"
        }
        assertEquals(title, proxy.evidenceTitle())
        val vpn = view.findings.count { it.ruleId == "network.vpn_active" }
        assertEquals(if (expected == "VPN") 1 else 0, vpn)
        assertFalse(view.findings.any { it.ruleId == "network.global_proxy_set" })
        val rows = JSONObject(ReportExporter.export(report)).getJSONArray("findings")
        val row = (0 until rows.length()).map { rows.getJSONObject(it) }
            .single { it.getString("ruleId") == proxy.ruleId }
        assertEquals(proxy.detail, row.getString("detail"))
        val raw = row.getJSONObject("raw")
        assertEquals(proxy.raw.size, raw.length())
        proxy.raw.forEach { (key, value) -> assertEquals(value, raw.getString(key)) }
        inst.sendStatus(2, Bundle().apply {
            putString("linkReview", "${proxy.evidenceTitle()} vpn=$vpn sources=${proxy.raw["sources"]}")
        })
    }

    /** Exercise the actual property reader in this test process only. No device proxy is changed. */
    @Test fun processProxyContext() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("proxyReview") == "1")
        val expected = requireNotNull(args.getString("expectedSystemCa"))
        val inst = InstrumentationRegistry.getInstrumentation()
        val scans = ScanOrchestrator(inst.targetContext)
        val props = mapOf("https.proxyHost" to "fixture.invalid", "https.proxyPort" to "18081")
        val original = props.mapValues { System.getProperty(it.key) }
        try {
            props.forEach { (key, value) -> System.setProperty(key, value) }
            val report = scans.scan(ScanTier.L2)
            val network = report.collectorResults.single { it.collector == CollectorId.C11_BEHAVIORAL }
            val proxy = network.findings.single { it.ruleId == "network.proxy_set" }
            assertTrue("HTTPS" in proxy.raw.getValue("sources").split(','))
            assertFalse(network.findings.any { it.ruleId == "network.global_proxy_set" })
            assertFalse(network.meta.containsKey("proxyHost"))
            val view = ReportPresenter.present(report)
            val cas = view.findings.filter { it.ruleId.startsWith("system_ca.") }
            val json = ReportExporter.export(report)
            assertFalse(json.contains("fixture.invalid"))
            assertFalse(view.toString().contains("fixture.invalid"))
            if (expected == "none") {
                assertTrue(cas.isEmpty())
                assertFalse(json.contains("networkContext"))
            } else {
                assertEquals("system_ca.$expected", cas.single().ruleId)
                assertTrue("proxy configured" in cas.single().raw.getValue("networkContext"))
                assertTrue(json.contains("networkContext"))
            }
            inst.sendStatus(2, Bundle().apply {
                putString("proxyReview", "https=true profiles=${cas.size} linked=${cas.isNotEmpty()}")
            })
        } finally {
            original.forEach { (key, value) ->
                if (value == null) System.clearProperty(key) else System.setProperty(key, value)
            }
        }
        assertEquals(original, props.mapValues { System.getProperty(it.key) })
    }

    @Test fun scanWithAndWithoutMountInput() {
        val expected = InstrumentationRegistry.getArguments().getString("expectedSystemCa")
        assumeTrue(expected != null)
        val ids = if (expected == "none") emptyList() else listOf("system_ca.$expected")
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val matcher = SystemCaProfiles(BundledSignatureDb.db.systemCas)
        val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion, null, null)

        fun verify(result: CollectorResult, stage: String, elapsed: Long) {
            assertEquals("complete", result.meta["systemCa"])
            val ca = result.findings.filter { it.ruleId.startsWith("system_ca.") }
            assertEquals(ids, ca.map { it.ruleId })
            for (hit in ca) {
                assertEquals(expected, hit.framework)
                assertEquals(Confidence.C, hit.confidence)
                assertEquals("system_ca_profile", hit.raw["evidence"])
                assertTrue(hit.raw.keys.all { it == "evidence" || it == "networkContext" })
                if (stage == "empty" || stage == "denied") assertFalse("networkContext" in hit.raw)
            }
            val mounts = result.findings.filter { it.ruleId == "mount.system_ca_tmpfs" }
            assertTrue(mounts.size <= 1 && mounts.all { it.framework == null })
            if (stage == "empty" || stage == "denied") assertTrue(mounts.isEmpty())
            inst.sendStatus(2, Bundle().apply {
                putString("caReview", "$stage status=${result.status} matches=${ca.size} mounts=${mounts.size} ms=$elapsed")
            })
        }

        for (denied in listOf(false, true)) {
            // Only the mount reader changes. Keep the device's real AndroidCAStore and matcher.
            val collector = MountCollector(
                mountInfoReader = { if (denied) throw SecurityException() else emptyList() },
                caMatcher = matcher::match, fsEntries = emptyList(), stDevPaths = emptyList(),
            )
            val start = SystemClock.elapsedRealtime()
            val result = collector.collect(input)
            verify(result, if (denied) "denied" else "empty", SystemClock.elapsedRealtime() - start)
            assertEquals(if (denied) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK, result.status)
        }
        val scans = ScanOrchestrator(context)
        assertFalse(scans.scan(ScanTier.L1).collectorResults.any { it.collector == CollectorId.C2_MOUNT })
        for (tier in listOf(ScanTier.L2, ScanTier.L3)) {
            val report = scans.scan(tier)
            val c2 = report.collectorResults.single { it.collector == CollectorId.C2_MOUNT }
            verify(c2, tier.name, report.elapsedMs)
            assertEquals(CollectorResult.Status.OK, c2.status)
            assertTrue(report.verdict.evidenceVector.containsAll(ids))
        }
    }
}
