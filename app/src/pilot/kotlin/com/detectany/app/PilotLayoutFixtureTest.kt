package com.detectany.app

import com.detectany.collectors.fsprobe.LayoutCapture
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.views.MountViewProbe
import com.detectany.sdk.MountMemoryTargets
import com.detectany.sdk.internal.MountReader
import com.detectany.protocol.Wire
import com.detectany.protocol.mounttrial.CaState
import com.detectany.protocol.mounttrial.Comparison
import com.detectany.protocol.mounttrial.Registration
import com.detectany.protocol.mounttrial.MountView
import com.detectany.data.signature.BundledSignatureDb
import org.junit.Assert.*
import org.junit.Test

class PilotLayoutFixtureTest {
    private val db = BundledSignatureDb.db
    private val plan = BundledSignatureDb.toEntries(db)
    private val pair = checkNotNull(plan.mountPair)
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val source = checkNotNull(plan.paths.single { it.id == "path.debug_ramdisk.magisk" }.framework)
    private val compiler = LayoutCapture.compilerTargets(plan.paths).first()
    private val root = "1 0 8:1 / / ro - ext4 fixture ro"
    private val pairRows = listOf(
        "2 1 0:2 / ${pair.parentPoint} rw - ${pair.parentType} ${pair.source} rw",
        "3 2 0:3 / ${pair.childPoint} rw - ${pair.childType} ${pair.source} rw",
    )

    private fun collector(rows: List<String>, paths: List<SignatureEntries.PathEntry> = plan.paths) =
        MountCollector(mountInfoReader = { rows }, deviceModel = { "fixture" }, stDevPaths = emptyList(),
            filesystemsReader = { listOf(plan.filesystems.single().fsName) }, fsEntries = plan.filesystems,
            mountPair = pair, mountChecks = plan.mountChecks, pathEntries = paths, overlaySources = db.overlaySources,
            statfsSampler = { longArrayOf() }, caMatcher = { null }, caStore = { throw SecurityException() })

    private fun sdk(rows: List<String>, certificates: MountMemoryTargets.CertificateReader? = null,
                    model: String = "fixture") =
        MountReader(extendedTable(), LayoutCapture.compilerTargets(plan.paths).map { it.path }, certificates,
            mounts = { rows }, registrations = { listOf(plan.filesystems.single().fsName) },
            model = { model }, device = { if (it == "/dev") 18 else null }, type = { null },
            views = MountViewProbe({ null }, { null }, { emptyList() })).read()

    private fun mixed(privatePoint: String): ByteArray {
        val compilerRow = "4 1 8:1 ${compiler.path}/bin/dex2oat64 /apex/com.android.art/bin/dex2oat64 ro - ext4 fixture ro"
        val rows = listOf(root, compilerRow, compilerRow.replace("64", "32"),
            "5 1 0:5 / /system/etc/security/cacerts rw - tmpfs tmpfs rw",
            "6 1 0:6 / /product/vendor ro - overlay overlay ro",
            "7 1 0:7 / /oem/fixture ro - overlay overlay ro,lowerdir=/data/adb-other",
            "8 1 0:8 / $privatePoint ro - overlay $source ro,lowerdir=/data/adb/example",
            "9 1 0:9 / /vendor/private rw - overlay overlay rw,upperdir=/data/adb/example",
            "10 1 0:10 / /product/fixture ro - overlay ${pair.source} ro",
            "11 1 0:11 / /debug_ramdisk/.$source rw - tmpfs tmpfs rw") + pairRows
        val trial = MountTrial.Extended("fixture")
        val observed = trial.observeLayout(collector(rows))
        val legacy = observed.collect(input)
        val bytes = trial.encodeLayout(db)
        assertArrayEquals(bytes, sdk(rows).data)
        trial.compareLayout(bytes, legacy)
        assertEquals(10, legacy.findings.size)
        assertEquals(listOf("C", "B", "B", "C"), legacy.findings.filter { it.ruleId.startsWith("mount.overlay.") }
            .map { it.confidence.name })
        assertEquals(setOf("root.4", "root.5", "root.8"), legacy.meta.keys.filter { it.startsWith("root.") }.toSet())
        assertThrows(IllegalArgumentException::class.java) { trial.encodeLayout(db.copy(overlaySources = emptyMap())) }
        assertThrows(IllegalArgumentException::class.java) { trial.encodeLayout(db.copy(paths = db.paths.reversed())) }
        assertThrows(IllegalStateException::class.java) { trial.compareLayout(bytes, legacy.copy(meta = emptyMap())) }
        assertThrows(IllegalStateException::class.java) {
            trial.compareLayout(bytes, legacy.copy(findings = legacy.findings.dropLast(1)))
        }
        return bytes
    }

    @Test fun privateOverlayPathCannotChangeTheProjection() {
        assertArrayEquals(mixed("/private/first"), mixed("/private/other"))
    }

    @Test fun rejectDriftAndOverflowWithoutAlteringTheScan() {
        val trial = MountTrial.Extended("fixture")
        assertThrows(IllegalArgumentException::class.java) { trial.observeLayout(collector(pairRows, emptyList())) }
        val rows = List(65) { i -> "${i+2} 1 0:1 / /fixture/$i ro - overlay overlay ro" }
        val legacy = trial.observeLayout(collector(rows)).collect(input)
        assertThrows(IllegalArgumentException::class.java) { sdk(rows) }
        assertEquals(65, legacy.findings.count { it.ruleId.startsWith("mount.overlay.") })
        assertThrows(IllegalStateException::class.java) { trial.encodeLayout(db) }
        trial.compare(trial.encode(db), legacy)
    }

    @Test fun incompleteTableCannotConfirmAnApparentlyMatchingPair() {
        val trial = MountTrial.Extended("fixture")
        val legacy = trial.observeLayout(collector(pairRows + "invalid")).collect(input)
        assertFalse(legacy.findings.any { it.ruleId == "mount.native_pair" })
        assertArrayEquals(trial.encodeLayout(db), sdk(pairRows + "invalid").data)
        trial.compareLayout(trial.encodeLayout(db), legacy)
    }

    @Test fun sdkKeepsIndependentGapsAndPerRoundGroups() {
        val missing = Wire.mountLayout(sdk(emptyList(), { throw SecurityException() }).data)
        assertEquals(MountView.VIEW_EMPTY, missing.round.sample.view)
        assertEquals(Registration.SKIPPED, missing.round.sample.registration)
        assertEquals(CaState.CA_INCOMPLETE, missing.round.caState)
        val overlay = "8 1 0:8 / /adb/modules/sample ro - overlay overlay ro"
        val value = sdk(listOf(root, overlay, overlay, overlay.replace("sample", "other")),
            { MountMemoryTargets.Certificates(true, listOf(1, 5)) }, "Pixel 8")
        assertEquals(listOf(1, 1, 3), value.groups)
        assertEquals(listOf(true, true, true), value.shared)
        val result = Wire.mountLayout(value.data)
        assertEquals(listOf(1, 5), result.round.caSlotsList)
        assertEquals(listOf(Comparison.SAME, Comparison.READ_UNAVAILABLE, Comparison.READ_UNAVAILABLE),
            result.round.devicesList)
        assertThrows(IllegalArgumentException::class.java) { MountMemoryTargets.Certificates(true, listOf(5, 1)) }
    }
}
