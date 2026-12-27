package com.detectany.engine

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportPresenter
import org.junit.Assert.assertEquals
import org.junit.Test

class PilotRuleParityTest {
    @Test fun allBindingsUseTheOriginalOrderWeightsAndPrefixes() {
        val rules = BundledRuleSet.ruleSet
        assertEquals(4L, rules.version)
        assertEquals(rules.rules.size, AndroidRules.V4.size)
        rules.rules.zip(AndroidRules.V4).forEach { (old, fresh) ->
            assertEquals(old.id, fresh.id)
            assertEquals(old.framework ?: old.category, fresh.domain)
            assertEquals(old.framework != null, fresh.named)
            assertEquals(old.weight, fresh.weight)
            assertEquals(old.matchRuleIdPrefixes, fresh.prefixes)
        }
    }

    @Test fun allCategoryDefaultsAndSpecialCodesMatchTheOriginalPresenter() {
        val special = listOf(
            "prop.verified_boot_lie", "prop.zygisk_denylists", "prop.test_keys", "prop.debuggable",
            "mount.system_ca_tmpfs", "system_ca.x", "mount.overlay.1", "mount.art_compiler.x",
            "mount.art_data_override", "mount.overlay_view", "selfguard.tracer_pid", "mem.maps_tampered",
            "mem.hidden_mapping", "virtual.clone_user", "emulator.sensor_constant", "battery.zero_temperature",
            "automation.known.x", "automation.unknown.x", "input.accessibility_ratio", "input.synthetic_ratio",
            "automation.instrumented", "screenshare.recording_active", "screenshare.virtual_display_posture",
            "network.vpn_active", "network.proxy_set", "network.global_proxy_set", "geo.tz_sim_mismatch", "sim.iso_mismatch",
        )
        val cases = Finding.Category.entries.map { "fixture" to it } + special.map { it to Finding.Category.HOOK }
        val findings = cases.map { (id, category) ->
            Finding(id, CollectorId.C7_CODE_INTEGRITY, Confidence.C, category, null, "fixture")
        }
        val engine = DetectionEngine(emptyList(), RulesEngine(BundledRuleSet.ruleSet))
        try {
            val report = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null), ScanTier.L2, findings)
            val codes = ReportPresenter.present(report).riskTypes
            cases.forEachIndexed { index, (id, category) ->
                assertEquals(codes.single { index in it.evidenceIndices }.code, "R" + AndroidRules.code(id, category.name))
            }
        } finally {
            engine.shutdown()
        }
    }
}
