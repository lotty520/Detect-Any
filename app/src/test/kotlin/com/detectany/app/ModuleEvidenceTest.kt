package com.detectany.app

import com.detectany.app.ui.evidenceTitle
import com.detectany.app.ui.groupByThreat
import com.detectany.collectors.fsprobe.MountAnalyzer
import com.detectany.collectors.fsprobe.MountInfoParser
import com.detectany.core.engine.ScoreModel
import com.detectany.core.model.Confidence
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.feature.report.ReportModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ModuleEvidenceTest {
    @Test fun hybridMountHasItsOwnWeakGroup() {
        val path = BundledSignatureDb.toEntries().paths.single { it.path == "/sys/module/hybridmount" }
        assertEquals(Confidence.C, path.confidence)
        assertEquals("hybridmount", path.framework)
        val view = ReportModel.FindingView(path.id, "C1_PATH", "WEAK", path.category.name, path.framework, "", emptyMap())
        val group = groupByThreat(listOf(view)).single()
        assertEquals("Hybrid Mount", group.name)
        assertEquals("Kernel module directory", view.evidenceTitle())
        assertEquals("ROOT_KERNEL", group.category.name)
    }

    @Test fun compilerMountLabelsDoNotAssumeAnInjection() {
        for (rule in listOf("mount.art_compiler.example", "mount.art_data_override")) {
            val view = ReportModel.FindingView(rule, "C2_MOUNT", "WEAK", "ROOT_USERSPACE", null, "", emptyMap())
            assertEquals("ART compiler mount", view.evidenceTitle())
        }
    }

    @Test fun nativePairDescribesOnlyTheMountSource() {
        val pair = requireNotNull(BundledSignatureDb.toEntries().mountPair)
        val view = ReportModel.FindingView("mount.native_pair", "C2_MOUNT", "WEAK", "ROOT_USERSPACE",
            pair.framework, "", mapOf("source" to pair.source, "mountPoint" to pair.parentPoint, "fstype" to pair.parentType))
        assertEquals("APatch mount source", view.evidenceTitle())
        assertTrue(groupByThreat(listOf(view)).single().desc.contains("unconfirmed"))
        assertEquals("APatch mount source", view.copy(ruleId = "mount.overlay_view").evidenceTitle())
        assertEquals("Separate terminal filesystem", view.copy(
            ruleId = "mount.devpts_shape", framework = null, raw = mapOf("evidence" to "separate_devpts"),
        ).evidenceTitle())
    }

    @Test fun overlaySourceIsOneWeakObservation() {
        val rows = MountInfoParser.parse(listOf(
            "1 0 0:40 / /system/etc rw - overlay APatch ro,lowerdir=/mnt/reqable-magisk/system/etc:/system/etc",
        ))
        val hit = MountAnalyzer().analyze(rows, overlaySources = BundledSignatureDb.db.overlaySources).single()
        val verdict = ScoreModel().score(listOf(hit), emptyList())
        assertEquals(mapOf("apatch" to 5), verdict.frameworkScores)
        assertFalse(verdict.conclusive)
        val view = ReportModel.FindingView(hit.ruleId, "C2_MOUNT", "WEAK", hit.category.name, hit.framework, hit.detail, hit.raw)
        assertEquals("APatch mount source", view.evidenceTitle())
        assertTrue(groupByThreat(listOf(view)).single().desc.contains("source"))
    }

    @Test fun networkTitlesKeepVpnAndLinkProxySeparate() {
        val proxy = ReportModel.FindingView(
            "network.proxy_set", "C11_BEHAVIORAL", "WEAK", "NETWORK_MITM", null,
            "Proxy configured", mapOf("sources" to "HTTP,DEFAULT"),
        )
        fun link(type: String, transport: String) = proxy.copy(
            raw = mapOf("linkProxyType" to type, "proxyLink" to transport),
        ).evidenceTitle()
        assertEquals("HTTP proxy on Wi-Fi", link("HTTP", "WIFI"))
        assertEquals("HTTP proxy on VPN", link("HTTP", "VPN"))
        val dual = mapOf("proxyLink" to "VPN", "linkProxyType" to "HTTP", "additionalWifiProxyTypes" to "HTTP")
        assertEquals("HTTP proxy on VPN and Wi-Fi", proxy.copy(raw = dual).evidenceTitle())
        assertEquals("VPN and Wi-Fi proxies", proxy.copy(raw = dual + ("linkProxyType" to "PAC")).evidenceTitle())
        assertEquals("HTTP proxy on Wi-Fi", proxy.copy(raw = mapOf("additionalWifiProxyTypes" to "HTTP")).evidenceTitle())
        assertEquals("Automatic proxy (PAC) on VPN", link("PAC", "VPN"))
        assertEquals("HTTP proxy", link("HTTP", "UNKNOWN"))
        assertEquals("VPN active", proxy.copy(ruleId = "network.vpn_active").evidenceTitle())
        assertEquals("Proxy configured", proxy.evidenceTitle())
        assertEquals("overlay", proxy.copy(ruleId = "mount.overlay").evidenceTitle())
    }

    @Test fun everySystemCaHasAnEvidenceScopedLabel() {
        for (profile in BundledSignatureDb.db.systemCas) {
            val item = ReportModel.FindingView(
                "system_ca.${profile.framework}", "C2_MOUNT", "WEAK", "NETWORK_MITM", profile.framework,
                "Certificate profile observed", mapOf("networkContext" to "VPN active"),
            )
            val group = groupByThreat(listOf(item)).single()
            assertTrue(group.name.endsWith(" CA"))
            assertTrue(group.desc.contains("unconfirmed"))
            assertEquals(Confidence.C, group.worst)
        }
    }

    @Test fun moduleLabelsPreserveEvidenceAndWeights() {
        val rows = MountInfoParser.parse(listOf(
            "1 0 1:1 /adb/modules/zygisk_lsposed/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro - f2fs /dev/block/test rw",
            "2 0 0:1 / /apex/com.android.conscrypt/cacerts rw - tmpfs tmpfs rw",
        ))
        val paths = BundledSignatureDb.toEntries().paths
        val analyzer = MountAnalyzer()
        val plain = analyzer.analyze(rows, pathEntries = paths)
        val mounts = analyzer.analyze(rows + rows, pathEntries = paths)
        assertEquals(plain.map { it.ruleId }, mounts.map { it.ruleId })
        val generic = mounts.single { it.ruleId == "mount.system_ca_tmpfs" }
        assertEquals(null, generic.framework)
        val named = mounts + generic.copy(
            ruleId = "system_ca.reqable", framework = "reqable", detail = "System CA profile matched",
            raw = mapOf("evidence" to "system_ca_profile"),
        )
        val verdict = ScoreModel().score(named, emptyList())
        assertFalse(verdict.conclusive)
        assertEquals(mapOf("lsposed" to 5, "reqable" to 5), verdict.frameworkScores)
        assertTrue(named.all { it.confidence == Confidence.C })
        val groups = groupByThreat(named.map {
            ReportModel.FindingView(it.ruleId, it.collector.name, "WEAK", it.category.name, it.framework, it.detail, it.raw)
        }).associateBy { it.key }
        assertEquals("Reqable CA", groups.getValue("reqable").name)
        assertFalse(groups.getValue("reqable").desc.contains("mount"))
        assertEquals("system_ca.reqable", groups.getValue("reqable").findings.single().ruleId)
        assertTrue(groups.getValue("lsposed").desc.contains("ART compiler"))
    }

    @Test fun sharedPropertyDoesNotIdentifyAnImplementation() {
        val signal = ReportModel.FindingView(
            "prop.zygisk_denylists", "C3_PROPERTY", "MED", "ROOT_USERSPACE", "zygisknext", "", emptyMap(),
        )
        val shared = groupByThreat(listOf(signal)).single()
        assertEquals("Zygisk signal", shared.name)
        assertTrue(shared.desc.contains("Strong Zygisk family indicator"))
        assertTrue(shared.desc.contains("cannot identify Zygisk Next"))
        assertEquals(Confidence.B, shared.worst)
        val independent = signal.copy(ruleId = "path.zygisk.module_dir")
        assertEquals("Zygisk Next", groupByThreat(listOf(signal, independent)).single().name)
    }
}
