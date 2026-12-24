package com.detectany.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.CollectorId
import com.detectany.core.model.PathCoverage
import com.detectany.data.signature.LocalAppLists
import com.detectany.feature.report.ReportPresenter
import com.detectany.collectors.appfp.AppFingerprintCollector
import com.detectany.collectors.behavior.BehaviorCollector
import com.detectany.collectors.codeintegrity.CodeIntegrityCollector
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.collectors.props.PropertyCollector
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.collectors.endpoints.EndpointCollector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Check each collector on a clean emulator and allow documented device differences.
 */
@RunWith(AndroidJUnit4::class)
class CollectorSmokeTest {

    private fun input() = ScanInput(ScanTier.L2, apiLevel = 35, targetSdk = 35, kernelRelease = "6.1.75", abi = "arm64-v8a")

    private fun run(c: com.detectany.core.model.Collector): CollectorResult = c.collect(input())

    private fun record(message: String) {
        InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
            putString("stream", "\nROOT-CHECK $message\n")
        })
    }

    @Test fun compareIsolatedCandidates() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val entries = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db)
        val baseline = entries.paths.filter { it.id.startsWith("path.su.") }
        val config = org.json.JSONArray(inst.context.assets.open("root-candidates.json").bufferedReader().use { it.readText() })
        val candidates = List(config.length()) { i ->
            val row = config.getJSONObject(i)
            baseline.first().copy(id = row.getString("id"), path = row.getString("path"))
        }
        val all = baseline + candidates
        assertEquals(all.size, all.distinctBy { it.path }.size)
        assertEquals(all.size, all.distinctBy { it.id }.size)
        for (entry in all) {
            val result = run(PathProbeCollector(listOf(entry)))
            val counts = requireNotNull(PathCoverage.from(result))
            assertEquals(1, counts.probed)
            val hit = result.findings.any { it.ruleId == entry.id }
            record("${entry.id} $counts hit=$hit")
        }
    }

    @Test fun rootEvidenceInCurrentScan() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val offline = InstrumentationRegistry.getArguments().getString("offlineBaseline") == "true"
        if (offline) {
            assertTrue("Expected a public build", "risk-apps.json" !in ctx.assets.list("").orEmpty())
            assertTrue(BuildConfig.DA_SIGNATURE_UPDATE_URL.isBlank())
        }
        val orchestrator = ScanOrchestrator(ctx)
        val report = orchestrator.scan(ScanTier.L2)
        val model = ReportPresenter.present(report)
        val path = requireNotNull(PathCoverage.from(report.collectorResults.single { it.collector == CollectorId.C1_PATH }))
        val version = orchestrator.signatureDbVersion.intValue
        if (offline) {
            assertEquals(BundledSignatureDb.db.version.toInt(), version)
            assertEquals(LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db).paths.size, path.probed)
        }
        val behavior = report.collectorResults.single { it.collector == CollectorId.C8_BEHAVIOR }
        val root = model.rootCorrelation
        val indices = root?.evidenceIndices.orEmpty()
        assertTrue(indices.all { it in report.findings.indices })
        record("v$version ${report.coverage.state} $path C8=${behavior.status} APD=${behavior.meta["apd.outcome"]} " +
            "level=${root?.level} evidence=${indices.size}")
    }

    @Test fun suLinkUsesTargetModeAndBrokenLinkDoesNotMatch() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = java.io.File(context.cacheDir, java.util.UUID.randomUUID().toString())
        assertTrue(dir.mkdir())
        val target = java.io.File(dir, "inert")
        val link = java.io.File(dir, "fixture")
        try {
            assertTrue(target.createNewFile())
            android.system.Os.symlink(target.path, link.path)
            val entry = BundledSignatureDb.toEntries().paths.first { it.id.startsWith("path.su.") }
            val probe = PathProbeCollector(listOf(entry.copy(path = link.path)))
            fun matched() = run(probe).findings.any { it.ruleId == entry.id }
            assertTrue(!matched())
            android.system.Os.chmod(target.path, 448) // owner rwx, empty file, never executed
            assertTrue(matched())
            assertTrue(target.delete())
            val broken = run(probe)
            assertTrue(broken.findings.isEmpty())
            assertEquals("1", broken.meta["absent"])
        } finally {
            link.delete()
            target.delete()
            dir.delete()
        }
    }

    @Test
    fun c1PathProbeCleanNoFalsePositive() {
        val r = run(PathProbeCollector(BundledSignatureDb.toEntries().paths))
        val paths = requireNotNull(com.detectany.core.model.PathCoverage.from(r))
        assertTrue(paths.resolved > 0)
        assertEquals(0, paths.failed)
        assertEquals(paths.status, r.status)
        assertEquals("Unexpected path findings: ${r.findings}", 0, r.findings.size)
    }

    @Test
    fun c2MountCollectorClean() {
        val r = run(MountCollector())
        assertTrue(r.status != CollectorResult.Status.BLOCKED)
        // Stock HyperOS overlays can yield weak evidence.
        val isEmu = android.os.Build.FINGERPRINT.contains("generic") || android.os.Build.PRODUCT.contains("sdk_gphone")
        if (isEmu) {
            assertEquals("Unexpected mounts on a clean emulator: ${r.findings}", 0, r.findings.size)
        } else {
            assertEquals(
                "Unexpected grade A or B mounts on a clean device: ${r.findings}",
                0,
                r.findings.count { it.confidence != com.detectany.core.model.Confidence.C },
            )
        }
        assertTrue(r.meta.getValue("mounts").toInt() > 10)
    }

    @Test
    fun c3PropertyCollectorClean() {
        val r = run(PropertyCollector())
        assertTrue(r.status != CollectorResult.Status.BLOCKED)
        if (isEmulator()) {
            assertEquals("Unexpected emulator property findings: ${r.findings}", 0, r.findings.filter { it.ruleId.startsWith("prop.") }.size)
        } else {
            // Physical devices may have root traces but should lack emulator properties.
            val fp = r.findings.filter { it.category == com.detectany.core.model.Finding.Category.EMULATOR }
            assertEquals("Emulator properties on physical hardware: $fp", 0, fp.size)
        }
        assertTrue(r.meta.getValue("count").toInt() > 100)
    }

    @Test
    fun c4EndpointCollectorDegradedOnApi35() {
        val r = run(EndpointCollector())
        // Android may restrict socket visibility. Expect a degraded result.
        assertEquals(CollectorResult.Status.DEGRADED, r.status)
        assertEquals(0, r.findings.size)
    }

    @Test
    fun c5AppFingerprintClean() {
        val r = run(AppFingerprintCollector.fromContext(androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext))
        assertEquals(CollectorResult.Status.OK, r.status)
        if (isEmulator()) {
            assertEquals("Unexpected clean emulator findings: ${r.findings.map { it.ruleId }}", 0, r.findings.size)
        } else {
            // Installed managers may be genuine findings. Check their grades.
            assertTrue(
                "Unexpected grades: ${r.findings.map { it.ruleId to it.confidence }}",
                r.findings.all { it.confidence == com.detectany.core.model.Confidence.B || it.confidence == com.detectany.core.model.Confidence.C },
            )
        }
    }

    @Test
    fun c6MemoryMapClean() {
        val r = run(MemoryMapCollector())
        assertTrue(r.status != CollectorResult.Status.BLOCKED)
        assertEquals("Unexpected memory findings: ${r.findings}", 0, r.findings.size)
        assertTrue(r.meta.getValue("mappings").toInt() > 100)
    }

    @Test
    fun c7CodeIntegrityClean() {
        val ctx = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val r = run(CodeIntegrityCollector(ownLib = { CodeIntegrityCollector.locateOwnLib(ctx) }))
        assertEquals("Unexpected C7 status: ${r.meta}", CollectorResult.Status.OK, r.status)
        // Verify that the prologue and GOT checks resolved a base address.
        assertTrue("C7 could not locate its own library: ${r.meta}", r.meta.containsKey("base"))
        if (isEmulator()) {
            assertEquals("Unexpected clean emulator findings: ${r.findings.map { it.ruleId }}", 0, r.findings.size)
        } else {
            // Allow genuine patches on modified devices.
            val prologues = r.findings.filter { it.ruleId.startsWith("integrity.prologue") }
            assertNoPrologueArtifacts("C7", prologues.map { it.raw["mem"] ?: "" })
        }
    }

    /** All-zero memory indicates a read artifact. Inspect the actual bytes. */
    internal fun assertNoPrologueArtifacts(tag: String, rawMems: List<String>) {
        val zeros = rawMems.filter { it.isNotEmpty() && it.all { c -> c == '0' } }
        assertTrue("$tag returned zero-filled memory from textRead: $zeros", zeros.isEmpty())
    }

    internal fun isEmulator(): Boolean = android.os.Build.FINGERPRINT.contains("generic") ||
        android.os.Build.MODEL.contains("Emulator") ||
        android.os.Build.PRODUCT.contains("sdk_gphone") ||
        android.os.Build.PRODUCT.contains("emulator")

    @Test
    fun c8ApatchDedicatedPositiveControl() {
        // Only opt in on an independently verified control device.
        org.junit.Assume.assumeTrue(
            androidx.test.platform.app.InstrumentationRegistry.getArguments().getString("apatchPositiveControl") == "1"
        )
        val r = run(BehaviorCollector(com.detectany.data.signature.BundledSignatureDb.toSupercallSpecs()))
        assertEquals(CollectorResult.Status.OK, r.status)
        assertEquals("MATCH", r.meta["apd.outcome"])
        assertEquals(1, r.findings.count { it.ruleId == "behavior.apatch_supercall" &&
            it.confidence == com.detectany.core.model.Confidence.B })
    }

    @Test
    fun c8BehaviorProbeCleanNoFalsePositive() {
        val r = run(BehaviorCollector(com.detectany.data.signature.BundledSignatureDb.toSupercallSpecs()))
        assertEquals(CollectorResult.Status.OK, r.status)
        // Stock kernels should reject unsupported operations.
        assertEquals("Unexpected behavior findings on a stock kernel (meta=${r.meta}): ${r.findings.map { it.ruleId to it.detail }}", 0, r.findings.size)
        assertTrue(r.meta.containsKey("ksuRet"))
        if (android.os.Process.is64Bit()) {
            assertTrue(r.meta.containsKey("apatchRet"))
        } else {
            assertEquals("UNSUPPORTED", r.meta["apd.outcome"])
        }
        assertTrue(r.meta.containsKey("nativebridgeError"))
    }
}
