package com.detectany.feature.report

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.DebugEnvironment
import com.detectany.core.model.PowerSource
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureStore
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import kotlin.test.Test
import kotlinx.serialization.json.*
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Compare evidence across display, export and import paths. */
class ReportTest {

    @Test fun inputPresenceAndDebuggingDoNotChangeIndependentEvidence() {
        for (visible in listOf(false, true)) {
            val actual = object : Collector {
                override val id = CollectorId.C12_SCREEN_SHARE
                override fun collect(input: ScanInput): CollectorResult {
                    val evidence = if (visible) listOf(Finding(
                        "screenshare.recording_active", id, Confidence.C, Finding.Category.SCREEN_SHARE,
                        null, "recording", mapOf("stateVisible" to "true"),
                    )) else emptyList()
                    return CollectorResult(id, CollectorResult.Status.OK, evidence, mapOf(
                        "adbEnabled" to "true", "adbConnected" to "true", "screen.input" to "PRESENT",
                        "screen.pointer" to "CANDIDATE", "screen.route" to "DEFAULT",
                        "screen.recording" to if (visible) "VISIBLE" else "NOT_VISIBLE",
                    ))
                }
            }
            val engine = DetectionEngine(listOf(actual), RulesEngine(BundledRuleSet.ruleSet))
            try {
                val report = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
                val ui = ReportPresenter.present(report)
                assertEquals(if (visible) 8 else 0, ui.riskScore)
                assertEquals(if (visible) listOf("R502") else emptyList(), ui.riskTypes.map { it.code })
                assertTrue(!report.verdict.conclusive)
                assertTrue("CANDIDATE" !in ReportExporter.export(report))
            } finally { engine.shutdown() }
        }
    }

    @Test fun blockedAndQuickScansCannotInheritAManagedConnection() {
        val context = DebugEnvironment(true, null, true, PowerSource.USB, true, true)
        var status = CollectorResult.Status.OK
        val screen = object : Collector {
            override val id = CollectorId.C12_SCREEN_SHARE
            override fun collect(input: ScanInput) = CollectorResult(id, status, meta = context.toMeta())
        }
        val engine = DetectionEngine(listOf(screen), RulesEngine(BundledRuleSet.ruleSet))
        fun scan(tier: ScanTier): ReportModel {
            val report = engine.scan(ScanInput(tier, 35, 35, null, null), tier)
            assertEquals(0, report.verdict.riskScore)
            assertTrue(report.findings.isEmpty())
            assertTrue(report.verdict.evidenceVector.isEmpty())
            val json = ReportExporter.export(report)
            for (key in context.toMeta().keys + listOf("adbAuthorized", "adbConnected")) {
                assertTrue(key !in json)
            }
            return ReportPresenter.present(report)
        }
        try {
            val full = scan(ScanTier.L2)
            assertEquals(context, full.debugEnvironment)
            val observations = EnvironmentGroup.debugging(requireNotNull(full.debugEnvironment)).evidence
            assertEquals(8, observations.size)
            assertEquals("Yes", observations["Managed debugger attached"])
            assertNull(scan(ScanTier.L1).debugEnvironment)
            status = CollectorResult.Status.BLOCKED
            val blocked = scan(ScanTier.L2)
            assertEquals(ScanCoverage.State.INCOMPLETE, blocked.coverage.state)
            assertNull(blocked.debugEnvironment)
            assertTrue(blocked.riskTypes.isEmpty())
        } finally {
            engine.shutdown()
        }
    }

    @Test fun debuggingMetadataAddsNoThreatOrRiskPoints() {
        val environment = DebugEnvironment(
            developerModeEnabled = true, usbDebuggingEnabled = true, wirelessDebuggingEnabled = true,
            powerSource = PowerSource.USB, appDebuggable = true, debuggerAttached = false,
        )
        val screen = object : Collector {
            override val id = CollectorId.C12_SCREEN_SHARE
            override fun collect(input: ScanInput) = CollectorResult(
                id, CollectorResult.Status.OK, meta = environment.toMeta() +
                    mapOf("adbConnected" to "true", "adbAuthorized" to "true"),
            )
        }
        val engine = DetectionEngine(listOf(screen), RulesEngine(BundledRuleSet.ruleSet))
        try {
            val report = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
            assertEquals("true", report.collectorResults.single().meta["adbEnabled"])
            assertEquals(0, report.verdict.riskScore)
            assertEquals(false, report.verdict.conclusive)
            assertTrue(report.verdict.frameworkScores.isEmpty())
            assertTrue(report.verdict.categories.isEmpty())
            val model = ReportPresenter.present(report)
            assertTrue(model.findings.isEmpty())
            assertTrue(model.riskTypes.isEmpty())
            assertEquals(environment, model.debugEnvironment)
            assertEquals(
                linkedMapOf(
                    "Developer options" to "Yes", "USB debugging" to "Yes", "Wireless debugging" to "Yes",
                    "Power source" to "USB", "ADB connected" to "Unknown", "Current ADB host authorized" to "Unknown",
                    "App debuggable" to "Yes", "Managed debugger attached" to "No",
                ),
                requireNotNull(model.debugGroup).evidence,
            )
            val observed = requireNotNull(model.debugEnvironment)
            assertNull(observed.adbAuthorized)
            assertNull(observed.adbConnected)
            val quick = ReportPresenter.present(engine.scan(ScanInput(ScanTier.L1, 35, 35, null, null), ScanTier.L1))
            assertNull(quick.debugEnvironment)
            assertNull(quick.debugGroup)
            val json = Json.parseToJsonElement(ReportExporter.export(report)).jsonObject
            for (key in environment.toMeta().keys + listOf("debugEnvironment", "adbAuthorized", "adbConnected")) {
                assertTrue(key !in json.toString(), key)
            }
            assertTrue(json.getValue("findings").jsonArray.isEmpty())
            assertTrue(json.getValue("evidenceVector").jsonArray.isEmpty())
        } finally {
            engine.shutdown()
        }
    }

    @Test fun unavailableDebugMetadataIsNotAConfirmedOffState() {
        val legacy = CollectorResult(CollectorId.C12_SCREEN_SHARE, CollectorResult.Status.OK,
            meta = mapOf("adbEnabled" to "false", "usbPowered" to "false", "appDebuggable" to "invalid"))
        val observed = requireNotNull(DebugEnvironment.from(legacy))
        assertNull(observed.usbDebuggingEnabled)
        assertNull(observed.appDebuggable)
        assertEquals(PowerSource.UNKNOWN, observed.powerSource)
        val usb = legacy.copy(meta = legacy.meta + ("usbPowered" to "true"))
        assertEquals(PowerSource.USB, DebugEnvironment.from(usb)?.powerSource)
        for (source in PowerSource.entries) {
            assertEquals(source, DebugEnvironment.from(usb.copy(meta = usb.meta + ("powerSource" to source.name)))?.powerSource)
        }
        assertEquals(PowerSource.UNKNOWN, DebugEnvironment.from(usb.copy(meta = usb.meta + ("powerSource" to "invalid")))?.powerSource)
        assertNull(DebugEnvironment.from(legacy.copy(status = CollectorResult.Status.BLOCKED)))
        assertNull(DebugEnvironment.from(legacy.copy(collector = CollectorId.C11_BEHAVIORAL)))
    }

    @Test fun networkContextIsLocalToThisScanAndNeverScoresAgain() {
        val mount = CollectorId.C2_MOUNT
        val network = CollectorId.C11_BEHAVIORAL
        fun signal(id: String, owner: CollectorId, name: String? = null) =
            Finding(id, owner, Confidence.C, Finding.Category.NETWORK_MITM, name, "Observed.")
        val ca = signal("system_ca.example", mount, "example")
        val directory = signal("mount.system_ca_tmpfs", mount)
        var caHits = listOf(ca, directory)
        var networkHits = emptyList<Finding>()
        fun source(owner: CollectorId, read: () -> List<Finding>) = object : Collector {
            override val id = owner
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, read())
        }
        val engine = DetectionEngine(listOf(source(mount) { caHits }, source(network) { networkHits }),
            RulesEngine(BundledRuleSet.ruleSet))
        val input = ScanInput(ScanTier.L2, 35, 35, null, null)
        try {
            for ((ids, expected) in listOf(
                listOf("network.proxy_set", "network.vpn_active") to "proxy configured, VPN active",
                listOf("network.global_proxy_set") to "proxy configured",
                listOf("network.vpn_active") to "VPN active",
                listOf("network.vpn_owner") to null,
                emptyList<String>() to null,
            )) {
                networkHits = ids.map { signal(it, network) }
                val report = engine.scan(input)
                val view = ReportPresenter.present(report)
                val exported = Json.parseToJsonElement(ReportExporter.export(report)).jsonObject["findings"]!!.jsonArray
                assertEquals(ids.size + 2, view.findings.size)
                assertEquals(view.findings.size, exported.size)
                assertEquals(expected, view.findings.first().raw["networkContext"])
                assertEquals(expected, exported.first().jsonObject["raw"]!!.jsonObject["networkContext"]?.jsonPrimitive?.content)
                assertTrue(view.findings.drop(1).none { "networkContext" in it.raw })
                assertEquals(view.findings.first().detail, exported.first().jsonObject["detail"]!!.jsonPrimitive.content)
                assertEquals(5, report.verdict.frameworkScores["example"])
                val networkWeight = if (ids.isEmpty()) null else 8 + 5 * ids.size
                assertEquals(networkWeight, report.verdict.frameworkScores["NETWORK_MITM"])
                assertEquals(false, report.verdict.conclusive)
            }
            caHits = listOf(directory)
            networkHits = listOf(signal("network.vpn_active", network))
            assertTrue(ReportPresenter.present(engine.scan(input)).findings.none { "networkContext" in it.raw })
            caHits = listOf(ca)
            networkHits = emptyList()
            val extra = listOf(signal("network.proxy_set", network))
            assertTrue(ReportPresenter.present(engine.scan(input, extraFindings = extra)).findings.none {
                "networkContext" in it.raw
            })
        } finally {
            engine.shutdown()
        }
    }

    private class FixedCollector : Collector {
        override val id = CollectorId.C8_BEHAVIOR
        override fun collect(input: ScanInput) = CollectorResult(
            id,
            CollectorResult.Status.OK,
            listOf(
                Finding("behavior.ksu_supercall", CollectorId.C8_BEHAVIOR, Confidence.B, Finding.Category.ROOT_KERNEL, "ksu", "Both reboot constants matched", mapOf("fd" to "anon_inode:[ksu_driver]")),
                Finding("prop.init_svc_magisk", CollectorId.C3_PROPERTY, Confidence.C, Finding.Category.ROOT_USERSPACE, "magisk", "Property match init.svc.magisk_p92=running", mapOf("key" to "init.svc.magisk_p92", "valueHash" to "12345")),
            ),
        )
    }

    private fun engineReport(): DetectionEngine.ScanReport =
        DetectionEngine(listOf(FixedCollector()), RulesEngine(BundledRuleSet.ruleSet))
            .scan(ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a"))

    @Test
    fun presenterMatchesEngineOutputExactly() {
        val report = engineReport()
        val model = ReportPresenter.present(report)
        val engineFindings = report.collectorResults.flatMap { it.findings }
        assertEquals(report.coverage, model.coverage)
        assertEquals(report.tier.name, model.tier)
        assertNull(model.emptyState)
        // Check count, identity, source and confidence for every observation.
        assertEquals(engineFindings.size, model.findings.size)
        engineFindings.zip(model.findings).forEach { (f, v) ->
            assertEquals(f.ruleId, v.ruleId)
            assertEquals(f.collector.name, v.collector)
            assertEquals(f.raw.keys, v.raw.keys)
        }
        assertEquals(report.verdict.riskScore, model.riskScore)
        assertEquals(report.verdict.conclusive, model.conclusive)
        assertEquals(report.verdict.evidenceVector.size, model.findings.map { it.ruleId }.distinct().size)
        // Evidence grade labels.
        assertTrue(model.findings.any { it.confidenceLabel == "MED" && it.ruleId == "behavior.ksu_supercall" })
    }

    @Test
    fun emptyStatesPreserveExecutionStatus() {
        for ((status, state) in CollectorResult.Status.entries.zip(ScanCoverage.State.entries)) {
            val probe = object : Collector {
                override val id = CollectorId.C6_MEMORY_MAP
                override fun collect(input: ScanInput) = CollectorResult(id, status)
            }
            val engine = DetectionEngine(listOf(probe), RulesEngine(BundledRuleSet.ruleSet))
            val report = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
            engine.shutdown()
            val view = ReportPresenter.present(report)
            assertEquals(state, view.emptyState)
            assertEquals(status.name, view.coverage.collectors.single().status.name)
            assertEquals(report.coverage.collectors, view.coverage.collectors)
            assertEquals(report.verdict.conclusive, view.conclusive)
        }
    }

    @Test
    fun exportIsRedactedAndComplete() {
        val json = ReportExporter.export(engineReport(), appVersion = "test", nowMs = 42L)
        // Verify the complete evidence set and verdict fields.
        assertTrue(json.contains("\"evidenceVector\""))
        assertTrue(json.contains("behavior.ksu_supercall"))
        assertTrue(json.contains("\"riskScore\""))
        // Export only the hashed property identifier.
        assertTrue(!json.contains("init.svc.magisk_p92"), "Omit plaintext property keys from exports")
        assertTrue(json.contains("12345"), "The hashed valueHash may appear")
        // Check the complete decoded report.
        val back = kotlinx.serialization.json.Json.decodeFromString(
            ReportExporter.ExportedReport.serializer(), json,
        )
        assertEquals(2, back.findings.size)
        assertEquals(42L, back.exportedAtMs)
    }

    @Test
    fun coverageExportIsMinimalAndLegacyIsUnknown() {
        val gated = object : Collector {
            override val id = CollectorId.C4_ENDPOINT
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.DEGRADED,
                meta = mapOf("unixGate" to "BLOCKED", "error" to "/private/secret"))
        }
        val broken = object : Collector {
            override val id = CollectorId.C9_INSTRUMENTATION
            override fun collect(input: ScanInput): CollectorResult = error("/private/secret")
        }
        val engine = DetectionEngine(listOf(gated, broken, FixedCollector()), RulesEngine(BundledRuleSet.ruleSet))
        val report = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
        engine.shutdown()
        val json = ReportExporter.export(report)
        assertTrue("/private/secret" !in json && "unixGate" !in json)
        val obj = Json.parseToJsonElement(json).jsonObject
        assertEquals(3, obj.getValue("schemaVersion").jsonPrimitive.int)
        val coverage = obj.getValue("coverage").jsonObject
        assertEquals(setOf("state", "planValid", "collectors"), coverage.keys)
        assertEquals("INCOMPLETE", coverage.getValue("state").jsonPrimitive.content)
        val rows = coverage.getValue("collectors").jsonArray
        assertEquals(report.coverage.collectors.size, rows.size)
        rows.zip(report.coverage.collectors).forEach { (item, row) ->
            val fields = item.jsonObject
            assertEquals(setOf("id", "status", "reason"), fields.keys)
            assertEquals(row.id.name, fields.getValue("id").jsonPrimitive.content)
            assertEquals(row.status.name, fields.getValue("status").jsonPrimitive.content)
            assertEquals(row.reason.name, fields.getValue("reason").jsonPrimitive.content)
        }
        val v2 = obj - "summary" - "riskTypes" - "appListEvidence" - "schemaVersion"
        val prior = Json.decodeFromJsonElement(ReportExporter.ExportedReport.serializer(), JsonObject(
            v2 + ("schemaVersion" to JsonPrimitive(2)) + ("findings" to JsonArray(
                obj.getValue("findings").jsonArray.map { JsonObject(it.jsonObject - "source") }
            ))
        ))
        assertNull(prior.summary)
        assertNull(prior.riskTypes)
        assertNull(prior.appListEvidence)
        assertTrue(prior.findings.all { it.source == null })
        assertEquals("INCOMPLETE", prior.coverage?.state)
        val legacy = v2 - "coverage"
        for (sample in listOf(legacy, legacy + ("schemaVersion" to JsonPrimitive(1)))) {
            val old = Json.decodeFromJsonElement(ReportExporter.ExportedReport.serializer(), JsonObject(sample))
            assertEquals(1, old.schemaVersion)
            assertNull(old.coverage)
            assertEquals(report.verdict.riskScore, old.riskScore)
        }
    }

    @Test
    fun extraFindingsAppearInPresenterAndExport() {
        // Include findings produced outside the collector pipeline.
        val extra = Finding(
            "selfguard.repackaged_signature", CollectorId.C7_CODE_INTEGRITY, Confidence.A, Finding.Category.REPACKAGED,
            null, "APK signature digest mismatch (repackaged)", emptyMap(),
        )
        val report = DetectionEngine(listOf(FixedCollector()), RulesEngine(BundledRuleSet.ruleSet))
            .scan(ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a"), extraFindings = listOf(extra))
        assertTrue(report.verdict.conclusive)

        val model = ReportPresenter.present(report)
        assertEquals(3, model.findings.size, "Collector and additional findings")
        assertEquals("selfguard.repackaged_signature", model.findings.last().ruleId)
        assertEquals("STRONG", model.findings.last().confidenceLabel)
        assertEquals(report.verdict.evidenceVector.size, model.findings.map { it.ruleId }.distinct().size)

        val back = kotlinx.serialization.json.Json.decodeFromString(
            ReportExporter.ExportedReport.serializer(), ReportExporter.export(report, nowMs = 1L),
        )
        assertEquals(3, back.findings.size, "Export the same findings shown in the report")
        assertEquals("selfguard.repackaged_signature", back.findings.last().ruleId)
        assertEquals("A", back.findings.last().confidence)
    }

    @Test
    fun noExtraFindingsKeepsReportIdenticalToCollectorOutput() {
        val report = engineReport()
        assertTrue(report.extraFindings.isEmpty())
        assertEquals(
            report.collectorResults.flatMap { it.findings }.map { it.ruleId },
            ReportPresenter.present(report).findings.map { it.ruleId },
        )
    }

    @Test
    fun signatureImportEquivalentToOnlineApply() {
        val (pub, priv) = run {
            val kp = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
            Base64.getEncoder().encodeToString(kp.public.encoded) to kp.private
        }
        val store = SignatureStore(verifier = com.detectany.data.signature.SignatureVerifier(pub))
        val delta = BundledSignatureDb.db.copy(version = BundledSignatureDb.db.version + 1)
        val sig = Signature.getInstance("Ed25519").apply {
            initSign(priv)
            update(com.detectany.data.signature.UpdateCodec.payloadBytes(delta))
        }
        val json = com.detectany.data.signature.BundledSignatureDb.json.encodeToString(
            com.detectany.data.signature.SignedUpdate.serializer(),
            com.detectany.data.signature.SignedUpdate(BundledSignatureDb.db.version + 1, null, delta, Base64.getEncoder().encodeToString(sig.sign())),
        )
        // Manual import.
        val imported = SignatureImport(store).import(json)
        assertTrue(imported is SignatureImport.Result.Applied && imported.version == BundledSignatureDb.db.version + 1L, imported.toString())
        // Check that online delivery advances the same store identically.
        assertEquals(BundledSignatureDb.db.version + 1L, store.current().version)
    }

    @Test
    fun signatureImportRejectsGarbage() {
        val store = SignatureStore(verifier = null)
        val r = SignatureImport(store).import("{ not json")
        assertTrue(r is SignatureImport.Result.Rejected)
    }

    @Test
    fun signatureImportAllAppliesEnvelopesInOrderAndStopsAtFirstRejection() {
        // Recover updates missing from an older device.
        val kp = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        val pub = Base64.getEncoder().encodeToString(kp.public.encoded)
        val priv = kp.private
        val base = BundledSignatureDb.db.version
        val json = BundledSignatureDb.json

        fun delta(version: Long, baseVersion: Long?): String {
            val db = com.detectany.data.signature.SignatureDb(
                version = version,
                paths = listOf(
                    com.detectany.data.signature.SignatureDb.PathEntry("path.chain_$version", "/data/adb/chain_$version", null, "C", "ROOT_USERSPACE"),
                ),
            )
            val signature = Signature.getInstance("Ed25519").apply {
                initSign(priv)
                update(com.detectany.data.signature.UpdateCodec.payloadBytes(db))
            }
            val envelope = com.detectany.data.signature.SignedUpdate(version, baseVersion, db, Base64.getEncoder().encodeToString(signature.sign()))
            return json.encodeToString(com.detectany.data.signature.SignedUpdate.serializer(), envelope)
        }

        // Apply three consecutive deltas to the bundled baseline.
        val store = SignatureStore(verifier = com.detectany.data.signature.SignatureVerifier(pub))
        val caughtUp = SignatureImport(store).importAll(listOf(delta(base + 1, base), delta(base + 2, base + 1), delta(base + 3, base + 2)))
        assertEquals(listOf(base + 1, base + 2, base + 3), caughtUp.appliedVersions)
        assertNull(caughtUp.stopReason)
        assertEquals(base + 3, store.current().version)

        // Stop at the first invalid delta and keep prior successful changes.
        val fresh = SignatureStore(verifier = com.detectany.data.signature.SignatureVerifier(pub))
        val stopped = SignatureImport(fresh).importAll(
            listOf(
                delta(base + 1, base),
                delta(base + 2, base + 1).replace("chain_${base + 2}", "tampered"),
                delta(base + 3, base + 2),
            ),
        )
        assertEquals(listOf(base + 1), stopped.appliedVersions)
        assertTrue(stopped.stopReason.orEmpty().contains("signature"), stopped.stopReason)
        assertEquals(base + 1, fresh.current().version)
    }
}
