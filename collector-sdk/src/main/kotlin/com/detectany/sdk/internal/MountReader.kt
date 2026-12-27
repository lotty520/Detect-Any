package com.detectany.sdk.internal

import android.os.Build
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.core.nativeplatform.views.*
import com.detectany.protocol.mounttrial.*
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.MountMemoryTargets
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException

/** All targets are compiled in or selected from the pinned public table before dispatch. */
internal class MountReader(
    private val table: MountMemoryTargets,
    private val compilers: List<String>,
    private val certificates: MountMemoryTargets.CertificateReader?,
    private val mounts: () -> List<String> = { File("/proc/self/mountinfo").procLines(4 * 1024 * 1024, 65536) },
    private val registrations: () -> List<String> = { File("/proc/filesystems").procLines(65536, 2048) },
    private val model: () -> String = { Build.MODEL },
    private val device: (String) -> Long? = { (JniSyscallBackend.statSvc(it) as? StatOutcome.Ok)?.dev },
    private val type: (String) -> Long? = { path ->
        SyscallJni.statfsSvc(path).takeIf { it.size == 5 && it[0] == 0L && it[1] == 0L }?.get(2)
    },
    private val views: MountViewProbe = MountViewProbe {
        File("/proc/self/mountstats").procLines(4 * 1024 * 1024, 65536).filter { it.startsWith("device ") }
    },
) : FullCollectorSdk.Reader {
    private fun registration(): Registration {
        val lines = readMountView(registrations) ?: return Registration.UNAVAILABLE
        val names = lines.map { it.substringAfterLast('\t').trim() }.filter { it.isNotEmpty() }
        return when {
            names.isEmpty() -> Registration.EMPTY
            table.registration in names -> Registration.PRESENT
            else -> Registration.ABSENT
        }
    }

    private fun compare(expected: Long?, actual: Long?) = when {
        expected == null -> Comparison.UNSUPPORTED
        actual == null -> Comparison.READ_UNAVAILABLE
        expected == actual -> Comparison.SAME
        else -> Comparison.DIFFERENT
    }

    private fun certificates(): MountMemoryTargets.Certificates? = try {
        certificates?.read()
    } catch (_: GeneralSecurityException) {
        null
    } catch (_: IOException) {
        null
    } catch (_: SecurityException) {
        null
    }

    override fun read(): FullCollectorSdk.Snapshot {
        val lines = readMountView(mounts)
        val entries = MountInfoParser.parse(lines.orEmpty())
        val view = when {
            lines == null -> MountView.VIEW_UNAVAILABLE
            lines.isEmpty() -> MountView.VIEW_EMPTY
            entries.size != lines.size -> MountView.VIEW_PARTIAL
            entries.size > 65535 -> MountView.VIEW_OVER_LIMIT
            else -> MountView.VIEW_COMPLETE
        }
        val complete = view == MountView.VIEW_COMPLETE || view == MountView.VIEW_OVER_LIMIT
        val sample = MountSample.newBuilder().setVersion(1).setView(view)
        if (view == MountView.VIEW_COMPLETE) sample.count = entries.size
        val round = MountRound.newBuilder().setVersion(2)
        if (!lines.isNullOrEmpty()) {
            val paths = listOf("/dev", "/proc", "/sys")
            table.baselines[model()]?.forEachIndexed { index, expected ->
                round.addDevices(compare(expected, readMountView { device(paths[index]) }))
            }
        }
        val parent = "/debug_ramdisk"
        val child = "/debug_ramdisk/pts"
        val pair = complete && matchesMountPair(entries, table.provider, parent, "tmpfs", child, "devpts")
        val layout = MountLayout.newBuilder().setVersion(3)
            .setPair(pair).setLayoutPoint(entries.any { it.mountPoint == parent || it.mountPoint == child })
            .setShapeConfirmed(views.nativeShape(parent, "tmpfs", child, "devpts", type))
            .setEtcDeclared(entries.any { it.mountPoint == SYSTEM_ETC })
            .setOverlayConfirmed(complete && confirmOverlay(entries, lines.orEmpty()))
            .setCaDirectory(entries.any { it.fstype == "tmpfs" &&
                (it.mountPoint == "/apex/com.android.conscrypt/cacerts" || it.mountPoint == "/system/etc/security/cacerts") })
            .setSourceCount(entries.count { it.source.equals(table.legacy, true) })
            .setDebugCount(entries.count { it.mountPoint.startsWith("$parent/.${table.legacy}") })
        require(layout.sourceCount <= 64 && layout.debugCount <= 64)
        val first = mutableMapOf<Int, Int>()
        val groups = mutableListOf<Int>()
        val shared = mutableListOf<Boolean>()
        for (entry in entries) {
            if (entry.fstype != "overlay") continue
            require(layout.overlaysCount < 64)
            val point = entry.mountPoint
            // Preserve the local rule equality groups. Neither point nor hash crosses the boundary.
            groups.add(first.getOrPut(point.hashCode()) { groups.size + 1 })
            shared.add(point.contains("/adb/modules", ignoreCase = true))
            val source = when {
                entry.source == table.provider -> OverlaySource.REGISTERED
                entry.source.equals(table.legacy, true) -> OverlaySource.LEGACY
                else -> OverlaySource.OTHER
            }
            val layers = if (entry.superOpts.none { it.contains("/data/adb") }) LayerShape.NONE
                else when (entry.moduleEvidence()) {
                    ModuleEvidence.NONE -> LayerShape.TRACE
                    ModuleEvidence.BACKING -> LayerShape.BACKING
                    ModuleEvidence.WRITABLE -> LayerShape.WRITABLE
                }
            val stock = point == "/product" || point.startsWith("/product/") ||
                point == "/oem" || point.startsWith("/oem/") || entry.isStockSystemOverlay()
            layout.addOverlays(OverlayFact.newBuilder().setSource(source).setLayers(layers).setStockShape(stock))
        }
        val verified = if (complete) verifiedCompilers(entries) else emptySet()
        for (entry in entries.filter { it.isCompilerTarget() }.sortedByDescending { it.mountId in verified }) {
            val path = entry.compilerModule() ?: continue
            require(layout.compilersCount < 16)
            layout.addCompilers(CompilerFact.newBuilder().setSlot(compilers.indexOf(path) + 1)
                .setCorroborated(entry.mountId in verified))
        }
        if (complete) for (entry in visiblePartitions(entries)) {
            val expected = filesystemMagic(entry.fstype)
            val actual = expected?.let { readMountView { type(entry.mountPoint) } }
            round.addPartitions(PartitionCheck.newBuilder().setSlot(FS_CROSS_SAMPLE_POINTS.indexOf(entry.mountPoint) + 1)
                .setRelation(compare(expected, actual)))
        }
        sample.registration = if (lines.isNullOrEmpty()) Registration.SKIPPED else registration()
        val ca = certificates()
        round.setSample(sample).setCaState(if (ca?.complete == true) CaState.CA_COMPLETE else CaState.CA_INCOMPLETE)
            .addAllCaSlots(ca?.indices.orEmpty())
        return FullCollectorSdk.Snapshot(layout.setRound(round).build().toByteArray(), groups, emptyList(), shared)
    }

    private fun confirmOverlay(entries: List<MountEntry>, lines: List<String>): Boolean {
        if (!views.matches(views.statistics(), table.provider, SYSTEM_ETC, "overlay")) return false
        val declared = entries.filter { it.mountPoint == SYSTEM_ETC }
        if (declared.size > 1 || declared.any { it.fstype != "overlay" }) return false
        return readMountView { type(SYSTEM_ETC) } == OVERLAY_MAGIC &&
            views.overlayView(entries, table.provider) { lines == mounts() }
    }
}
