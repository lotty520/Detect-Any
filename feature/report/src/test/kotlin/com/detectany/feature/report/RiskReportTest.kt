package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.ScanCoverage.State
import com.detectany.core.model.*
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json

class RiskReportTest {
    private val behavior = Finding("behavior.apatch_supercall", C8_BEHAVIOR, Confidence.B, ROOT_KERNEL,
        "apatch", "fixture", mapOf("ret" to "7"))
    private val token = "${behavior.ruleId}:1:arm64-v8a:" + "a".repeat(64)
    private val kernel = CollectorResult(C8_BEHAVIOR, CollectorResult.Status.OK, listOf(behavior), mapOf(
        "root.0" to token, "apd.outcome" to "MATCH", "apd.abi" to "arm64-v8a",
        "apatchRet" to "7", "apatchErrno" to "0",
    ))
    private val property = Finding("prop.zygisk_denylists", C3_PROPERTY, Confidence.B, ROOT_USERSPACE,
        "zygisknext", "", mapOf("key" to "ro.zygisk.denylists"))
    private val mismatch = Finding("prop.verified_boot_lie", C3_PROPERTY, Confidence.A, ANTI_DETECT_PRESENT, null, "",
        mapOf("vbs" to "green".hashCode().toString()))
    private val props = CollectorResult(C3_PROPERTY, CollectorResult.Status.OK, listOf(property, mismatch),
        mapOf("root.0" to property.ruleId))
    private val admitted = RootPolicy(mapOf(token to setOf(property.ruleId)))

    private fun report(vararg inputs: CollectorResult): DetectionEngine.ScanReport {
        val engine = DetectionEngine(inputs.map { row ->
            object : Collector {
                override val id = row.collector
                override fun collect(input: ScanInput) = row
            }
        }, RulesEngine(BundledRuleSet.ruleSet))
        return try {
            engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
        } finally {
            engine.shutdown()
        }
    }

    private fun exportWithoutTiming(scan: DetectionEngine.ScanReport) =
        ReportExporter.export(scan.copy(elapsedMs = 0), nowMs = 42)

    @Test fun correctedMountDoesNotShiftReferencesOntoAnotherFinding() {
        val weak = overlay.copy(framework = null, raw = overlay.raw - "source" - "statfs")
        val conflict = Finding("mount.fstype_cross.1", C2_MOUNT, Confidence.B, ROOT_KERNEL, null, "")
        for (prefix in listOf(listOf(weak.copy(confidence = Confidence.B), conflict), listOf(weak))) {
            val rows = prefix + overlay
            val scan = report(c2.copy(findings = rows, meta = mapOf("root.${rows.lastIndex}" to overlay.ruleId)))
            val ui = ReportPresenter.present(scan)
            val out = ReportExporter.readRedacted(exportWithoutTiming(scan))
            assertEquals(listOf(rows.lastIndex), ui.rootCorrelation?.evidenceIndices)
            assertEquals("apatch", out.findings[rows.lastIndex].framework)
            assertEquals(listOf(0, rows.lastIndex), ui.riskTypes.single { it.code == "R104" }.evidenceIndices)
            assertEquals(prefix.size == 2, ui.riskTypes.any { it.code == "R101" })
            assertEquals(ui.riskTypes, out.riskTypes)
            assertEquals(scan.verdict.evidenceVector, out.evidenceVector)
        }
    }

    @Test fun isolatedComponentAndInstallationDoNotAdmitAHost() {
        val component = module.copy(ruleId = "component.kernelpatch.dir", framework = null,
            raw = mapOf("path" to "/sys/module/kernelpatch"))
        val isolated = c1.copy(findings = listOf(component), meta = c1.meta + ("root.0" to component.ruleId))
        val app = CollectorResult(C5_APP_FINGERPRINT, CollectorResult.Status.OK,
            listOf(Finding("app.apatch", C5_APP_FINGERPRINT, Confidence.B, ROOT_USERSPACE, "apatch", "")))
        for (rows in listOf(listOf(isolated), listOf(app), listOf(app, isolated), listOf(isolated, c2))) {
            val scan = report(*rows.toTypedArray())
            assertTrue(hybrid.evaluate(scan)?.level in listOf(null, RootCorrelation.Level.SUSPECTED))
            assertTrue(scan.verdict.frameworkScores.getOrDefault("apatch", 0) <= 5)
            assertTrue(!scan.verdict.conclusive)
        }
        // Traditional boot or a different host does not require the module directory.
        assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(report(kernel))?.level)
        val other = behavior.copy(ruleId = "behavior.ksu_supercall", framework = "ksu")
        val foreign = kernel.copy(findings = listOf(other))
        assertTrue(admitted.evaluate(report(foreign, isolated))?.kernel.isNullOrEmpty())
    }

    @Test fun lowMountCountAndRejectedAttestationCannotReplaceThePropertyGroup() {
        // APR-FR-006/010. Exercise the production policy and an isolated approved mount path.
        val count = Finding("mount.too_clean", C2_MOUNT, Confidence.B, ANTI_DETECT_PRESENT, null, "",
            mapOf("count" to "169", "baseline" to "260"))
        val claim = Finding("attest.software_root_hardware_claim", C13_ATTESTATION, Confidence.C,
            ATTESTATION_SPOOF, null, "")
        val attestation = CollectorResult(C13_ATTESTATION, CollectorResult.Status.DEGRADED, listOf(claim))
        assertEquals("R105", RiskType.of(count).name)
        assertEquals("R106", RiskType.of(claim).name)
        val countOnly = c2.copy(findings = listOf(count), meta = emptyMap())
        assertEquals(null, hybrid.evaluate(report(countOnly, attestation).copy(tier = ScanTier.L3)))
        val mounts = c2.copy(findings = listOf(overlay, count))
        // APR-FR-006. Preserve independent anomalies even when the model has no count baseline.
        val withCount = report(c1, mounts, props)
        val withoutCount = report(c1, c2, props)
        for (scan in listOf(withCount, withoutCount)) {
            val root = requireNotNull(ReportPresenter.present(scan).rootCorrelation)
            assertTrue(scan.verdict.conclusive)
            assertEquals(RootCorrelation.Level.SUSPECTED, root.level)
            assertEquals(listOf(module, overlay, property), root.evidenceIndices.map { scan.findings[it] })
            assertTrue(root.concealment.isEmpty())
        }
        assertEquals(withCount.findings - count, withoutCount.findings)
        // Without an independent A, the count can change the overall verdict but not the ROOT level.
        val residual = props.copy(findings = listOf(property))
        val single = report(residual)
        val pair = report(residual, countOnly)
        assertTrue(!single.verdict.conclusive && pair.verdict.conclusive)
        assertEquals(ReportPresenter.present(single).rootCorrelation, ReportPresenter.present(pair).rootCorrelation)
        for (propertyGroup in listOf(props, props.copy(findings = listOf(property)),
            props.copy(findings = listOf(mismatch), meta = emptyMap()),
            props.copy(findings = emptyList(), meta = emptyMap()))) {
            val scan = report(c1, mounts, propertyGroup, attestation).copy(tier = ScanTier.L3)
            val production = requireNotNull(ReportPresenter.present(scan).rootCorrelation)
            assertEquals(RootCorrelation.Level.SUSPECTED, production.level)
            assertTrue(production.concealment.isEmpty())
            val isolated = requireNotNull(hybrid.evaluate(scan))
            val complete = propertyGroup == props
            assertEquals(if (complete) RootCorrelation.Level.ROOT_AND_HIDE else RootCorrelation.Level.CONFIRMED,
                isolated.level)
            assertEquals(if (complete) listOf(property, mismatch) else emptyList(),
                isolated.concealment.map { scan.findings[it] })
            for (root in listOf(production, isolated)) {
                assertEquals(listOf(module, overlay), root.mount.map { scan.findings[it] })
                assertTrue(root.evidenceIndices.none { scan.findings[it] in listOf(count, claim) })
            }
        }
    }

    @Test fun stripWholePropertyGroupBeforeAdmittingHiddenRoot() {
        val full = report(props, kernel)
        val stripped = report(props.copy(findings = emptyList(), meta = emptyMap()), kernel)
        val withoutHide = RootPolicy(mapOf(token to emptySet()))
        assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(stripped)?.level)
        assertEquals(RootCorrelation.Level.ROOT_AND_HIDE, admitted.evaluate(full)?.level)
        assertEquals(RootCorrelation.Level.CONFIRMED, withoutHide.evaluate(full)?.level)
        assertEquals(RootCorrelation.Level.SUSPECTED, RootPolicy.production.evaluate(full)?.level)
        val before = exportWithoutTiming(full)
        for (row in listOf(props.copy(meta = mapOf("root.1" to property.ruleId)),
            props.copy(findings = listOf(property, property)), props.copy(findings = listOf(mismatch)))) {
            assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(report(kernel, row))?.level)
        }
        assertEquals(before, exportWithoutTiming(full))
    }

    @Test fun singleCertifiedKernelAndSeparateConcealmentHaveDistinctGates() {
        val direct = report(kernel)
        assertTrue(!direct.verdict.conclusive)
        assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(direct)?.level)
        val combined = report(kernel, props)
        assertEquals(RootCorrelation.Level.SUSPECTED, ReportPresenter.present(combined).rootCorrelation?.level)
        assertEquals(RootCorrelation.Level.SUSPECTED, admitted.evaluate(report(props))?.level)
        val result = requireNotNull(admitted.evaluate(combined))
        assertEquals(RootCorrelation.Level.ROOT_AND_HIDE, result.level)
        assertEquals(listOf(0), result.kernel)
        assertEquals(listOf(1, 2), result.concealment)
        assertEquals(RootCorrelation.Level.CONFIRMED, RootPolicy(mapOf(token to emptySet())).evaluate(combined)?.level)
        val changed = kernel.copy(meta = kernel.meta + ("root.0" to (token.dropLast(1) + "b")))
        assertEquals(RootCorrelation.Level.SUSPECTED, admitted.evaluate(report(changed))?.level)
        val blocked = props.copy(status = CollectorResult.Status.BLOCKED)
        assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(report(blocked, kernel))?.level)
        val partial = props.copy(status = CollectorResult.Status.DEGRADED, findings = listOf(property, mismatch, mismatch))
        val reversed = report(partial, kernel)
        assertEquals(listOf(3), admitted.evaluate(reversed)?.kernel)
        assertEquals(result.level, admitted.evaluate(reversed.copy(tier = ScanTier.L3))?.level)
        assertEquals(null, admitted.evaluate(reversed.copy(tier = ScanTier.L1)))
        assertEquals(null, admitted.evaluate(report(kernel, kernel)))
        assertEquals(null, admitted.evaluate(report(kernel.copy(collector = C5_APP_FINGERPRINT))))
        assertEquals(null, admitted.evaluate(report(kernel.copy(meta = kernel.meta - "root.0"))))
        assertEquals(null, admitted.evaluate(report(props.copy(findings = listOf(mismatch))).copy(extraFindings = listOf(behavior))))
        assertEquals(null, admitted.evaluate(report(props.copy(findings = listOf(property.copy(raw = mapOf("key" to "other")))))))
    }

    private val module = Finding("path.hybridmount.module_dir", C1_PATH, Confidence.C, ROOT_KERNEL,
        "hybridmount", "", mapOf("path" to "/sys/module/hybridmount"))
    private val overlay = Finding("mount.overlay.2084404003", C2_MOUNT, Confidence.C, ROOT_USERSPACE,
        "apatch", "", mapOf("mountPoint" to "/system/etc", "source" to "APatch", "fstype" to "overlay", "statfs" to "match"))
    private val c1 = CollectorResult(C1_PATH, CollectorResult.Status.DEGRADED, listOf(module),
        PathCoverage(1, 0, 1, 0).toMeta() + ("root.0" to module.ruleId))
    private val c2 = CollectorResult(C2_MOUNT, CollectorResult.Status.OK, listOf(overlay),
        mapOf("root.0" to overlay.ruleId, "systemEtcStatfs" to "match"))
    private val hybrid = RootPolicy(emptyMap(), HybridMountApproval.ROOT_AND_ZYGISK)

    @Test fun sharedPolicyDomainCannotStandInForAnAdmittedKernelResponse() {
        // APR-FR-005/006. A shared domain is ambiguous even with a stale response marker.
        val label = Finding("behavior.selinux_label.magisk", C8_BEHAVIOR, Confidence.B,
            ROOT_KERNEL, "magisk", "fixture", mapOf("errno" to "1"))
        for (meta in listOf(emptyMap(), kernel.meta)) {
            val labels = kernel.copy(findings = listOf(label), meta = meta)
            val alone = report(labels)
            assertEquals(null, admitted.evaluate(alone))
            assertEquals(null, ReportPresenter.present(alone).rootCorrelation)
            val withProperties = report(labels, props)
            val root = requireNotNull(admitted.evaluate(withProperties))
            assertEquals(RootCorrelation.Level.SUSPECTED, root.level)
            assertEquals(listOf(1), root.evidenceIndices)
            assertTrue(root.kernel.isEmpty() && root.concealment.isEmpty())
        }
        val together = kernel.copy(findings = listOf(behavior, label))
        val scan = report(together)
        assertEquals(listOf(0), admitted.evaluate(scan)?.evidenceIndices)
        assertEquals(RootPolicy.production.evaluate(report(kernel)), RootPolicy.production.evaluate(scan))
    }

    @Test fun fallbackMountSourceDoesNotConfirmHostOrEarnAPatchRuleBonus() {
        // The APatch source string alone does not identify which host ran the mount module.
        for (scan in listOf(report(c2), report(c1, c2), report(c2, c1))) {
            val root = requireNotNull(ReportPresenter.present(scan).rootCorrelation)
            assertEquals(RootCorrelation.Level.SUSPECTED, root.level)
            assertTrue(!root.mountConfirmed && root.kernel.isEmpty() && root.concealment.isEmpty())
            assertTrue(scan.verdict.frameworkScores.getOrDefault("apatch", 0) <= 5)
            assertTrue(!scan.verdict.conclusive)
        }
    }

    @Test fun artOverrideAndSoftwareAttestationCannotConfirmOrImplyConcealment() {
        val point = "/apex/com.android.art/bin/dex2oat64"
        val anonymous = Finding("mount.art_data_override", C2_MOUNT, Confidence.C, ROOT_USERSPACE,
            null, "", mapOf("mountPoint" to point, "evidence" to "art_data_override"))
        val known = anonymous.copy(ruleId = "mount.art_compiler.example", framework = "example", category = HOOK,
            raw = mapOf("mountPoint" to point, "evidence" to "module_art_compiler", "pathSignature" to "path.example"))
        fun marked(f: Finding) = c2.copy(findings = listOf(f), meta = mapOf("root.0" to f.ruleId))
        val claim = Finding("attest.software_root_hardware_claim", C13_ATTESTATION, Confidence.C, ATTESTATION_SPOOF,
            null, "")
        val attestation = CollectorResult(C13_ATTESTATION, CollectorResult.Status.DEGRADED, listOf(claim))
        val policy = RootPolicy(mapOf(token to setOf(property.ruleId)), HybridMountApproval.ROOT_AND_ZYGISK)
        fun l3(vararg rows: CollectorResult) = report(*rows).copy(tier = ScanTier.L3)
        assertEquals(null, policy.evaluate(l3(attestation)))
        for (art in listOf(known, anonymous)) {
            val row = marked(art)
            val scan = l3(row, attestation)
            val result = requireNotNull(ReportPresenter.present(scan).rootCorrelation)
            assertEquals(RootCorrelation.Level.SUSPECTED, result.level)
            assertEquals(listOf(0), result.evidenceIndices)
            assertEquals(result, policy.evaluate(l3(row)))
            assertEquals("R104", RiskType.of(art).name)
            assertEquals(result, policy.evaluate(l3(row, attestation, c1)))
            val withKernel = requireNotNull(policy.evaluate(l3(row, kernel, attestation)))
            assertEquals(RootCorrelation.Level.CONFIRMED, withKernel.level)
            assertEquals(withKernel, policy.evaluate(l3(row, kernel)))
            assertTrue(withKernel.concealment.isEmpty())
            val noMark = l3(row.copy(meta = emptyMap()), attestation)
            assertEquals(null, policy.evaluate(noMark))
            assertEquals(scan.verdict, noMark.verdict)
            assertEquals(exportWithoutTiming(scan), exportWithoutTiming(noMark))
            assertEquals(null, policy.evaluate(report(row).copy(tier = ScanTier.L1)))
            assertEquals(null, policy.evaluate(report(row, row)))
            assertEquals(null, policy.evaluate(report(marked(art.copy(confidence = Confidence.B)))))
            assertEquals(null, policy.evaluate(report(marked(art.copy(raw = art.raw + ("mountPoint" to "$point.bak"))))))
        }
        assertEquals(null, policy.evaluate(report(marked(known.copy(framework = "other")))))
        assertEquals(null, policy.evaluate(report(marked(anonymous.copy(framework = "example")))))
    }

    @Test fun mountChecksCannotReplaceAnApprovedHybridTarget() {
        val shape = overlay.copy(ruleId = "mount.devpts_shape", framework = null,
            raw = mapOf("evidence" to "separate_devpts"))
        val view = overlay.copy(ruleId = "mount.overlay_view")
        for ((hit, key) in listOf(shape to "devptsShape", view to "overlayView")) {
            val meta = c2.meta + mapOf("root.0" to hit.ruleId, key to "match")
            val row = c2.copy(findings = listOf(hit), meta = meta)
            val scan = report(row)
            assertEquals(if (hit == shape) RiskType.R102 else RiskType.R104, RiskType.of(hit))
            val root = requireNotNull(ReportPresenter.present(scan).rootCorrelation)
            assertEquals(listOf(0), root.traces)
            assertEquals(RootCorrelation.Level.SUSPECTED, root.level)
            assertEquals(root, hybrid.evaluate(report(row.copy(status = CollectorResult.Status.DEGRADED))))
            assertEquals(root, hybrid.evaluate(scan.copy(tier = ScanTier.L3)))
            val combined = requireNotNull(hybrid.evaluate(report(c1, row, props)))
            assertEquals(RootCorrelation.Level.SUSPECTED, combined.level)
            assertTrue(combined.mount.isEmpty() && combined.concealment.isEmpty())
            for (missing in listOf("root.0", key)) {
                val noMark = report(row.copy(meta = meta - missing))
                assertEquals(null, hybrid.evaluate(noMark))
                assertEquals(scan.verdict, noMark.verdict)
                assertEquals(exportWithoutTiming(scan), exportWithoutTiming(noMark))
            }
            assertEquals(null, hybrid.evaluate(report(row.copy(status = CollectorResult.Status.BLOCKED))))
            assertEquals(null, hybrid.evaluate(report(row.copy(findings = listOf(hit.copy(confidence = Confidence.B))))))
        }
    }

    @Test fun testInstrumentationCanChangeTheDeviceVerdictWithoutAddingRootEvidence() {
        // APR-FR-007/011. Compare the scoring inputs of the two launch modes in isolation.
        val file = Finding("path.frida.server", C1_PATH, Confidence.B, INSTRUMENTATION, "frida", "")
        val path = c1.copy(findings = listOf(file), meta = PathCoverage(1, 0, 1, 0).toMeta())
        val native = overlay.copy(ruleId = "mount.native_pair", raw = mapOf(
            "mountPoint" to "/work", "fstype" to "tmpfs", "source" to "APatch",
        ))
        val mount = c2.copy(findings = listOf(native), meta = mapOf("root.0" to native.ruleId))
        val runner = Finding("automation.instrumented", C11_BEHAVIORAL, Confidence.B, AUTOMATION,
            "instrumentation", "")
        val normal = report(path, mount)
        val testing = report(path, mount, CollectorResult(C11_BEHAVIORAL, CollectorResult.Status.OK, listOf(runner)))
        assertEquals(20, normal.verdict.riskScore)
        assertTrue(!normal.verdict.conclusive)
        assertEquals(50, testing.verdict.riskScore)
        assertTrue(testing.verdict.conclusive)
        val root = requireNotNull(ReportPresenter.present(normal).rootCorrelation)
        assertEquals(RootCorrelation.Level.SUSPECTED, root.level)
        assertEquals(listOf(1), root.evidenceIndices)
        assertEquals(root, ReportPresenter.present(testing).rootCorrelation)
        assertEquals(null, ReportPresenter.present(report(path)).rootCorrelation)
    }

    @Test fun productionKeepsRootTracesWhenIndependentEvidenceDisappears() {
        // APR-FR-005/006. Remove each of the six observations independently, including
        // combinations not observed on a device. A boot mismatch alone is not a ROOT reference.
        val su = Finding("path.su.system", C1_PATH, Confidence.C, ROOT_USERSPACE, null, "",
            mapOf("path" to "/system/bin/su"))
        val art = Finding("mount.art_compiler.example", C2_MOUNT, Confidence.C, HOOK, "example", "",
            mapOf("mountPoint" to "/apex/com.android.art/bin/dex2oat64",
                "evidence" to "module_art_compiler", "pathSignature" to "path.example"))
        val observations = listOf(module, su, overlay, art, property, behavior)
        for (mask in 0 until (1 shl observations.size)) {
            val active = observations.filterIndexed { i, _ -> mask and (1 shl i) != 0 }
            val rows = listOf(c1, c2, props, kernel).map { row ->
                val selected = active.filter { it.collector == row.collector }
                val meta = when (row.collector) {
                    C1_PATH -> PathCoverage(selected.size, 2 - selected.size, 1, 0).toMeta()
                    C2_MOUNT -> if (overlay in selected) mapOf("systemEtcStatfs" to "match") else emptyMap()
                    C8_BEHAVIOR -> if (behavior in selected) kernel.meta - "root.0" else emptyMap()
                    else -> emptyMap()
                }.toMutableMap()
                selected.forEachIndexed { i, finding ->
                    if (finding != su) meta["root.$i"] = if (finding == behavior) token else finding.ruleId
                }
                row.copy(findings = if (row.collector == C3_PROPERTY) selected + mismatch else selected, meta = meta)
            }
            val scan = report(*rows.toTypedArray())
            val presented = ReportPresenter.present(scan)
            val root = presented.rootCorrelation
            assertEquals((active + mismatch).map { it.ruleId }.sorted(), presented.findings.map { it.ruleId }.sorted())
            assertTrue(scan.verdict.conclusive)
            // ROOT-FR-009. An unpaired directory remains a finding, outside the ROOT summary.
            val expected = if (overlay in active) active else active - module
            if (expected.isEmpty()) {
                assertEquals(null, root, "mask=$mask")
                continue
            }
            val actual = requireNotNull(root) { "mask=$mask" }
            assertEquals(RootCorrelation.Level.SUSPECTED, actual.level, "mask=$mask")
            assertEquals(expected, actual.evidenceIndices.sorted().map { scan.findings[it] }, "mask=$mask")
            assertEquals(module in active && overlay in active, actual.mount.isNotEmpty())
            assertTrue(!actual.mountConfirmed && actual.kernel.isEmpty() && actual.concealment.isEmpty())
        }
    }

    @Test fun nativeMountPairIsOnlyOneTraceEvenWithHybridApproval() {
        val native = overlay.copy(ruleId = "mount.native_pair", raw = mapOf(
            "mountPoint" to "/work", "fstype" to "tmpfs", "source" to "Provider",
        ))
        val row = c2.copy(findings = listOf(native), meta = mapOf("root.0" to native.ruleId))
        val scan = report(row)
        val actual = requireNotNull(ReportPresenter.present(scan).rootCorrelation)
        assertEquals(RootCorrelation.Level.SUSPECTED, actual.level)
        assertEquals(listOf(0), actual.evidenceIndices)
        assertTrue(actual.mount.isEmpty() && !actual.mountConfirmed)
        assertEquals(RootCorrelation.Level.SUSPECTED, hybrid.evaluate(report(c1, row, props))?.level)
        assertEquals(actual, hybrid.evaluate(scan.copy(tier = ScanTier.L3)))
        assertEquals(null, hybrid.evaluate(scan.copy(tier = ScanTier.L1)))
        assertEquals(null, hybrid.evaluate(report(row.copy(meta = emptyMap()))))
        assertEquals(null, hybrid.evaluate(report(row.copy(findings = listOf(native.copy(confidence = Confidence.B))))))
        assertEquals(null, hybrid.evaluate(report(row.copy(status = CollectorResult.Status.BLOCKED))))
    }

    @Test fun hybridPairAndIndependentPropertyApprovalAreSeparate() {
        val blocked = kernel.copy(status = CollectorResult.Status.BLOCKED)
        val raw = report(c2, props, c1, blocked)
        val original = ReportPresenter.present(raw)
        val preview = requireNotNull(original.rootCorrelation)
        assertEquals(RootCorrelation.Level.SUSPECTED, preview.level)
        assertEquals(listOf(0, 3), preview.mount)
        assertTrue(!preview.mountConfirmed)
        assertEquals(listOf(1), preview.traces)
        val rootOnly = RootPolicy(emptyMap(), HybridMountApproval.ROOT_ONLY)
        val confirmed = requireNotNull(rootOnly.evaluate(raw))
        assertEquals(RootCorrelation.Level.CONFIRMED, confirmed.level)
        assertTrue(confirmed.kernel.isEmpty() && confirmed.mountConfirmed)
        assertTrue(confirmed.concealment.isEmpty())
        val hidden = requireNotNull(hybrid.evaluate(raw))
        assertEquals(RootCorrelation.Level.ROOT_AND_HIDE, hidden.level)
        assertEquals(listOf(1, 2), hidden.concealment)
        assertEquals(listOf(0, 1, 2, 3), hidden.evidenceIndices.sorted())
        assertEquals(hidden, hybrid.evaluate(raw.copy(tier = ScanTier.L3)))
        assertEquals(null, hybrid.evaluate(raw.copy(tier = ScanTier.L1)))
        assertEquals(RootCorrelation.Level.CONFIRMED, hybrid.evaluate(report(c1, c2))?.level)
        assertEquals(RootCorrelation.Level.CONFIRMED, hybrid.evaluate(report(c1, c2,
            props.copy(status = CollectorResult.Status.BLOCKED)))?.level)
        val wrongBoot = props.copy(findings = listOf(property, mismatch.copy(raw = emptyMap())))
        assertEquals(RootCorrelation.Level.CONFIRMED, hybrid.evaluate(report(c1, c2, wrongBoot))?.level)
        val magisk = property.copy(ruleId = "prop.magisk_version", framework = "magisk", raw = mapOf("key" to "ro.magisk.version"))
        val otherProps = props.copy(findings = listOf(magisk, mismatch), meta = mapOf("root.0" to magisk.ruleId))
        assertEquals(RootCorrelation.Level.CONFIRMED, hybrid.evaluate(report(c1, c2, otherProps))?.level)
        val withoutMark = raw.copy(collectorResults = raw.collectorResults.map {
            if (it.collector == C1_PATH) it.copy(meta = it.meta - "root.0") else it
        })
        assertEquals(original.copy(rootCorrelation = null), ReportPresenter.present(withoutMark).copy(rootCorrelation = null))
        assertEquals(ReportExporter.export(raw, nowMs = 42), ReportExporter.export(withoutMark, nowMs = 42))
    }

    @Test fun hybridEvidenceCannotBorrowFromOtherRowsScansOrApprovals() {
        assertEquals(null, hybrid.evaluate(report(c1)))
        assertEquals(RootCorrelation.Level.SUSPECTED, hybrid.evaluate(report(c2, props))?.level)
        for (bad in listOf(
            c1.copy(status = CollectorResult.Status.BLOCKED),
            c1.copy(meta = mapOf("root.1" to module.ruleId)),
            c1.copy(findings = listOf(module.copy(framework = "other"))),
            c1.copy(findings = listOf(module.copy(raw = mapOf("path" to "/sys/module/other")))),
            c1.copy(findings = listOf(module.copy(confidence = Confidence.B))),
        )) assertEquals(RootCorrelation.Level.SUSPECTED, hybrid.evaluate(report(bad, c2, props))?.level)
        fun altered(key: String, value: String) = c2.copy(findings = listOf(overlay.copy(raw = overlay.raw + (key to value))))
        val partial = altered("statfs", "unavailable").copy(meta = c2.meta + ("systemEtcStatfs" to "unavailable"))
        val fallback = requireNotNull(hybrid.evaluate(report(c1, partial, props)))
        assertEquals(RootCorrelation.Level.SUSPECTED, fallback.level)
        assertTrue(fallback.mount.isEmpty() && fallback.concealment.isEmpty())
        assertTrue(1 in fallback.traces)
        for (bad in listOf(
            altered("mountPoint", "/vendor/etc"), altered("source", "APatch-extra"),
            altered("fstype", "tmpfs"), altered("statfs", "mismatch"),
            c2.copy(meta = c2.meta - "root.0"),
            c2.copy(meta = c2.meta + ("systemEtcStatfs" to "unavailable")),
            c2.copy(findings = listOf(overlay.copy(framework = "other"))),
            c2.copy(findings = listOf(overlay.copy(ruleId = "mount.overlay.123")), meta = c2.meta + ("root.0" to "mount.overlay.123")),
            c2.copy(status = CollectorResult.Status.BLOCKED),
        )) assertEquals(RootCorrelation.Level.SUSPECTED, hybrid.evaluate(report(c1, bad, props))?.level)
        val both = report(c1, c2, kernel, props)
        val bothApproved = RootPolicy(mapOf(token to emptySet()), HybridMountApproval.ROOT_AND_ZYGISK)
        val result = requireNotNull(bothApproved.evaluate(both))
        assertEquals(RootCorrelation.Level.ROOT_AND_HIDE, result.level)
        assertEquals(listOf(2), result.kernel)
        assertEquals(listOf(0, 1), result.mount)
        assertEquals((0..4).toList(), result.evidenceIndices.sorted())
        assertEquals(RootCorrelation.Level.CONFIRMED, RootPolicy(mapOf(token to emptySet())).evaluate(both)?.level)
        assertEquals(RootCorrelation.Level.CONFIRMED, bothApproved.evaluate(report(kernel, props))?.level)
        assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(report(kernel, c1, c2))?.level)
        assertEquals(RootCorrelation.Level.SUSPECTED, hybrid.evaluate(report(c1, c1, c2, props))?.level)
    }

    @Test fun kernelDriverRequiresMatchingSuccessfulTranscript() {
        val ksu = "behavior.ksu_supercall"
        val proof = "$ksu:1:arm64-v8a:" + "c".repeat(64)
        val policy = RootPolicy(mapOf(proof to emptySet()))
        val finding = Finding(ksu, C8_BEHAVIOR, Confidence.B, ROOT_KERNEL, "ksu", "",
            mapOf("fd" to "anon_inode:[ksu_driver]", "errno" to "0", "ret" to "0"))
        val hit = kernel.copy(findings = listOf(finding), meta = mapOf("root.0" to proof, "ksuRet" to "ret=0;errno=0"))
        assertEquals(RootCorrelation.Level.CONFIRMED, policy.evaluate(report(hit))?.level)
        assertEquals(null, policy.evaluate(report(hit.copy(meta = hit.meta + ("ksuRet" to "ret=-1;errno=1")))))
        assertEquals(null, policy.evaluate(report(hit.copy(findings = listOf(finding.copy(raw = finding.raw - "errno"))))))
    }

    @Test fun staticAndMountEvidenceNeverUpgradeByCountOrCoverage() {
        val su = Finding("path.su.demo", C1_PATH, Confidence.C, ROOT_USERSPACE, null, "",
            mapOf("path" to "/fixture/su"))
        val files = CollectorResult(C1_PATH, CollectorResult.Status.OK, listOf(su))
        val mount = Finding("mount.overlay.123", C2_MOUNT, Confidence.B, ROOT_USERSPACE, null, "",
            mapOf("fstype" to "overlay", "upperdir" to "data_adb"))
        val mounts = CollectorResult(C2_MOUNT, CollectorResult.Status.OK, listOf(mount, mount),
            mapOf("root.1" to mount.ruleId))
        assertEquals(listOf(1), admitted.evaluate(report(mounts))?.traces)
        assertEquals(null, admitted.evaluate(report(mounts.copy(meta = emptyMap()))))
        assertEquals(RootCorrelation.Level.SUSPECTED, admitted.evaluate(report(files))?.level)
        assertEquals(RootCorrelation.Level.SUSPECTED, admitted.evaluate(report(files, mounts, props))?.level)
        assertEquals(RootCorrelation.Level.SUSPECTED, admitted.evaluate(report(mounts,
            kernel.copy(status = CollectorResult.Status.BLOCKED)))?.level)
        // C2 supplies source only on an exact lookup in this scan's overlay provider map.
        val named = mount.copy(confidence = Confidence.C, framework = "fixture",
            raw = mapOf("fstype" to "overlay", "source" to "fixture-source"))
        assertEquals(listOf(1), admitted.evaluate(report(mounts.copy(findings = listOf(named, named))))?.traces)
        val registered = mounts.copy(findings = listOf(Finding("fs.susfs", C2_MOUNT, Confidence.B,
            ROOT_KERNEL, "susfs", "", mapOf("fsName" to "susfs"))))
        assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(report(registered, kernel))?.level)
    }

    @Test fun timeoutDropsTheCurrentKernelOnlyAndDoesNotReuseTheLastMatch() {
        val release = java.util.concurrent.CountDownLatch(1)
        val slow = object : Collector {
            override val id = C8_BEHAVIOR
            override fun collect(input: ScanInput): CollectorResult {
                release.await(5, java.util.concurrent.TimeUnit.SECONDS)
                return kernel
            }
        }
        val mount = object : Collector {
            override val id = C2_MOUNT
            override fun collect(input: ScanInput): CollectorResult {
                val hit = Finding("mount.overlay.1", id, Confidence.B, ROOT_USERSPACE, null, "",
                    mapOf("fstype" to "overlay", "upperdir" to "data_adb"))
                return CollectorResult(id, CollectorResult.Status.OK, listOf(hit), mapOf("root.0" to hit.ruleId))
            }
        }
        val engine = DetectionEngine(listOf(mount, slow), RulesEngine(BundledRuleSet.ruleSet), collectorTimeoutMs = 500)
        try {
            assertEquals(RootCorrelation.Level.CONFIRMED, admitted.evaluate(report(kernel))?.level)
            val partial = engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null))
            assertEquals(com.detectany.core.engine.ScanCoverage.Reason.TIMEOUT,
                partial.coverage.collectors.single { it.id == C8_BEHAVIOR }.reason)
            release.countDown()
            assertEquals(RootCorrelation.Level.SUSPECTED, admitted.evaluate(partial)?.level)
            assertEquals(listOf(0), admitted.evaluate(partial)?.traces)
        } finally {
            release.countDown()
            engine.shutdown()
        }
    }

    @Test fun concurrentReportsNeverCombineEvidence() {
        val a = report(kernel)
        val b = report(props)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val runs = List(20) { i -> pool.submit<RootCorrelation.Level> {
                requireNotNull(admitted.evaluate(if (i % 2 == 0) a else b)).level
            } }
            runs.forEachIndexed { i, future ->
                assertEquals(if (i % 2 == 0) RootCorrelation.Level.CONFIRMED else RootCorrelation.Level.SUSPECTED,
                    future.get(5, java.util.concurrent.TimeUnit.SECONDS))
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test fun profileObservationIsDirectButCannotInfluenceScoreOrRuleBonuses() {
        val observed = UserEnvironment(UserEnvironment.Type.WORK, UserEnvironment.Basis.USER_FLAGS,
            false, true, true, 2, 1, false)
        val clone = Finding("virtual.clone_user", C10_VIRTUAL_ENV, Confidence.C, VIRTUAL_ENV, "clone_user", "Clone")
        var rows = emptyList<Finding>()
        var state = observed
        val collector = object : Collector {
            override val id = C10_VIRTUAL_ENV
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, rows, state.toMeta())
        }
        val engine = DetectionEngine(listOf(collector), RulesEngine(BundledRuleSet.ruleSet))
        fun scan(tier: ScanTier = ScanTier.L2) = engine.scan(ScanInput(tier, 35, 35, null, null), tier)
        try {
            val report = scan()
            val ui = ReportPresenter.present(report)
            assertEquals(0, ui.riskScore)
            assertTrue(!ui.conclusive && ui.frameworkScores.isEmpty() && ui.categories.isEmpty())
            assertEquals("Work profile", ui.userGroup?.evidence?.get("Current user type"))
            assertEquals("1", ui.userGroup?.evidence?.get("Other profiles with this app"))
            assertEquals("R307", ui.userGroup?.code)
            assertTrue(ui.riskTypes.isEmpty() && ui.findings.isEmpty())
            assertTrue(ui.appListEvidence.isEmpty())
            val json = ReportExporter.export(report)
            assertTrue("user.type" !in json && "user.managed" !in json && "user.visible" !in json)
            val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
            assertEquals(ui.riskTypes, out.riskTypes)
            assertTrue(out.findings.isEmpty() && out.evidenceVector.isEmpty() && "R307" !in json)
            assertEquals(null, ReportPresenter.present(scan(ScanTier.L1)).userGroup)
            state = observed.copy(type = UserEnvironment.Type.CLONE, basis = UserEnvironment.Basis.USER_TYPE,
                managed = false, otherInstalls = 0)
            rows = listOf(clone)
            val single = scan()
            state = state.copy(otherInstalls = 1)
            val both = scan()
            assertEquals(10, single.verdict.riskScore)
            assertEquals(single.verdict.frameworkScores, both.verdict.frameworkScores)
            assertEquals(single.verdict.riskScore, both.verdict.riskScore)
            assertEquals(listOf("R303"), ReportPresenter.present(both).riskTypes.map { it.code })
            assertEquals("R307", ReportPresenter.present(both).userGroup?.code)
            rows = emptyList()
            state = observed.copy(otherInstalls = 0)
            val clean = ReportPresenter.present(scan())
            assertTrue(clean.riskTypes.isEmpty())
            assertEquals("USER_ENVIRONMENT", clean.userGroup?.code)
            assertEquals("0", clean.userGroup?.evidence?.get("Other profiles with this app"))
            state = observed.copy(otherInstalls = null)
            val unknown = ReportPresenter.present(scan())
            assertEquals("USER_ENVIRONMENT", unknown.userGroup?.code)
            assertEquals("Unknown", unknown.userGroup?.evidence?.get("Other profiles with this app"))
            assertEquals("Unknown", unknown.userGroup?.evidence?.get("Installs by user type"))
            state = observed.copy(type = UserEnvironment.Type.SYSTEM, basis = UserEnvironment.Basis.USER_TYPE,
                system = true, managed = false, profile = false, visibleUsers = 4, otherInstalls = 2, workInstalls = 1,
                otherTypes = mapOf(UserEnvironment.Type.CLONE to 1, UserEnvironment.Type.WORK to 1))
            val primary = scan()
            val visible = ReportPresenter.present(primary)
            val card = requireNotNull(visible.userGroup)
            assertEquals("R307", card.code)
            assertEquals("3", card.evidence["Visible app installs including self"])
            assertEquals("System user × 1\nWork profile × 1\nClone profile × 1", card.evidence["Installs by user type"])
            assertTrue(visible.riskTypes.isEmpty() && visible.findings.isEmpty() && visible.riskScore == 0)
            val exported = ReportExporter.export(primary)
            assertTrue("user.installs" !in exported && "CLONE" !in exported && "R307" !in exported)
        } finally {
            engine.shutdown()
        }
    }

    @Test fun ratingRespectsCoverageAndExistingColorBands() {
        for (score in 0..100) for (state in State.entries) {
            val expected = when (score) {
                in 70..100 -> RiskRating.HIGH
                in 40..69 -> RiskRating.MEDIUM
                else -> if (state == State.COMPLETE) RiskRating.LOW else RiskRating.INSUFFICIENT
            }
            assertEquals(expected, RiskRating.of(score, state))
        }
    }

    @Test fun multipleFrameworksAndDuplicatesKeepDistinctIndices() {
        val a = Finding("mount.overlay.1", C2_MOUNT, Confidence.C, ROOT_KERNEL, "one", "")
        val b = Finding("prop.verified_boot_lie", C3_PROPERTY, Confidence.A, ANTI_DETECT_PRESENT, null, "")
        val hits = EvidenceIndex.build(listOf(a, b, a.copy(framework = "two"), a)).riskTypes
        assertEquals(listOf("R103", "R104"), hits.map { it.code })
        assertEquals(listOf(1), hits.first().evidenceIndices)
        assertEquals(listOf(0, 2, 3), hits.last().evidenceIndices)
    }

    @Test fun signalsUseSpecificTypesWithoutPromotingAccessibilityToControl() {
        val shared = Finding("prop.zygisk_denylists", C3_PROPERTY, Confidence.B, ROOT_USERSPACE, "zygisknext", "")
        assertEquals(RiskType.R202, RiskType.of(shared))
        val cases = mapOf(
            "automation.unknown.demo" to "R401", "input.accessibility_ratio" to "R403",
            "overlay.touch_obscured" to "R505", "screenshare.recording_active" to "R502",
            "screenshare.virtual_display_observed" to "R504", "screenshare.virtual_display_shell_control" to "R503",
            "network.vpn_active" to "R601", "network.proxy_set" to "R602", "system_ca.demo" to "R603",
        )
        for ((id, expected) in cases) {
            val f = Finding(id, C12_SCREEN_SHARE, Confidence.C,
                if (id.startsWith("overlay.")) OVERLAY_INJECTION else AUTOMATION, null, "")
            assertEquals(expected, RiskType.of(f).name, id)
        }
        assertTrue(RiskType.entries.none { it.name in setOf("R802", "R804") })
    }

    @Test fun appOnlyReportIsSeparateAndDoesNotExportPrivateMarkers() {
        val probe = object : Collector {
            override val id = C5_APP_FINGERPRINT
            override fun collect(input: ScanInput) = CollectorResult(id, CollectorResult.Status.OK, listOf(
                Finding("app.demo", id, Confidence.B, ROOT_KERNEL, "demo", "org.example.private",
                    mapOf("package" to "org.example.private", "probes" to "privateMarker")),
            ))
        }
        val engine = DetectionEngine(listOf(probe), RulesEngine(BundledRuleSet.ruleSet))
        val report = try { engine.scan(ScanInput(ScanTier.L2, 35, 35, null, null)) } finally { engine.shutdown() }
        val json = ReportExporter.export(report)
        assertTrue("org.example.private" !in json && "privateMarker" !in json)
        val out = Json.decodeFromString(ReportExporter.ExportedReport.serializer(), json)
        assertEquals(RiskSummary(0, RiskRating.LOW, false, "COMPLETE"), out.summary)
        assertEquals(emptyList(), out.riskTypes)
        assertEquals(listOf(0), out.appListEvidence)
        assertEquals("APP_LIST", out.findings.single().source)
        assertEquals("Local app list match", ReportPresenter.present(report).findings.single().detail)
    }
}
