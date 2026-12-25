package com.detectany.app

import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.collectors.fsprobe.MountInfoParser
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.data.signature.BundledSignatureDb
import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in diagnostics only. Multiple views of one mount never count as independent evidence. */
class MountViewReviewTest {
    private val inst = InstrumentationRegistry.getInstrumentation()

    @Test fun statfsReportsRawErrnoAndClearsItOnSuccess() {
        val missing = SyscallJni.statfsSvc("/system/etc/detectany_missing_statfs_control")
        assertEquals(5, missing.size)
        assertEquals(1L, missing[0])
        assertEquals(OsConstants.ENOENT.toLong(), missing[1])
        val present = SyscallJni.statfsSvc("/")
        assertEquals(5, present.size)
        assertEquals(0L, present[0])
        assertEquals(0L, present[1])
        assertTrue(present[2] != 0L)
    }

    private fun emit(line: String) {
        inst.sendStatus(2, Bundle().apply { putString("mountReview", line) })
    }

    @Test fun alternateLayoutReplay() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("aprReview") == "1")
        val pair = requireNotNull(BundledSignatureDb.db.mountPair)
        val lines = listOf("2 1 0:1 / /sbin rw - ${pair.parentType} ${pair.source} rw",
            "3 2 0:2 / /sbin/pts rw - ${pair.childType} ${pair.source} rw")
        val snapshot = ReviewSnapshot(ReviewVersion(ScanTier.L2, BundledSignatureDb.db.version,
            com.detectany.core.rules.BundledRuleSet.ruleSet.version), lines, null, DirectoryObservation(Visibility.OFF))
        assertEquals(Layout.ABSENT, snapshot.layout(false))
        assertEquals(Layout.ALTERNATE, snapshot.layout(true))
        assertEquals(Layout.UNKNOWN, snapshot.copy(lines = null).layout(true))
        emit("syntheticLayoutReplay=verified")
    }

    /** Controlled replay only. System state and the ordinary scan are never modified. */
    @Test fun missingDeclarationReplay() {
        val profile = InstrumentationRegistry.getArguments().getString("mountReplay")
        assumeTrue(profile in listOf("native", "overlay", "none"))
        val db = BundledSignatureDb.db
        val entries = BundledSignatureDb.toEntries(db)
        val input = ScanInput(ScanTier.L2, android.os.Build.VERSION.SDK_INT,
            inst.targetContext.applicationInfo.targetSdkVersion, null, null)
        val collector = MountCollector(
            mountChecks = requireNotNull(entries.mountChecks),
            mountPair = requireNotNull(entries.mountPair),
            overlaySources = db.overlaySources,
            mountInfoReader = {
                if (profile == "native") throw IOException("fixture")
                File("/proc/self/mountinfo").readLines().filterNot {
                    MountInfoParser.parseLine(it)?.mountPoint == "/system/etc"
                }
            },
        )
        val result = collector.collect(input)
        assertEquals(if (profile == "native") CollectorResult.Status.DEGRADED else CollectorResult.Status.OK, result.status)
        val ids = result.findings.map { it.ruleId }
        val expected = when (profile) {
            "native" -> listOf("mount.devpts_shape")
            "overlay" -> listOf("mount.overlay_view")
            else -> emptyList()
        }
        assertEquals(expected, ids.filter { it == "mount.devpts_shape" || it == "mount.overlay_view" })
        expected.forEach { id -> assertEquals(id, result.meta["root.${ids.indexOf(id)}"]) }
        emit("replay=$profile verified=true")
    }

    private fun directory(path: String): String = try {
        if (OsConstants.S_ISDIR(Os.lstat(path).st_mode)) "dir" else "other"
    } catch (e: ErrnoException) {
        when (e.errno) {
            OsConstants.ENOENT -> "absent"
            OsConstants.EACCES, OsConstants.EPERM -> "denied"
            else -> "error"
        }
    }

    private data class View(val state: String, val id: Long? = null, val device: Long? = null)

    private fun snapshot(name: String): List<String>? = try {
        File("/proc/self/$name").readLines().takeIf { it.isNotEmpty() }
    } catch (_: IOException) {
        null
    }

    // Keep the descriptor open until both of its observations have been made.
    private fun view(path: String): View = try {
        val closeOnExec = if (android.os.Build.VERSION.SDK_INT >= 27) OsConstants.O_CLOEXEC else 0x80000
        val fd = Os.open(path, OsConstants.O_RDONLY or OsConstants.O_NONBLOCK or closeOnExec, 0)
        try {
            ParcelFileDescriptor.dup(fd).use {
                val id = File("/proc/self/fdinfo/${it.fd}").useLines { lines ->
                    lines.filter { line -> line.startsWith("mnt_id:") }.singleOrNull()
                        ?.substringAfter(':')?.trim()?.toLongOrNull()?.takeIf { value -> value > 0 }
                }
                if (id == null) View("missingId") else View("ok", id, Os.fstat(fd).st_dev)
            }
        } finally {
            Os.close(fd)
        }
    } catch (e: ErrnoException) {
        View(when (e.errno) {
            OsConstants.ENOENT -> "absent"
            OsConstants.EACCES, OsConstants.EPERM -> "denied"
            else -> "error"
        })
    } catch (_: IOException) {
        View("unreadable")
    }

    // No mount tables, terminal opens or provider labels. Compare only kernel metadata.
    @Test fun compareNativeFilesystems() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("mountReview") == "1")
        assertEquals(inst.targetContext.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val pair = requireNotNull(BundledSignatureDb.db.mountPair)
        val control = "/dev/pts"
        val paths = listOf(pair.parentPoint, pair.childPoint, control)
        val types = paths.map { path ->
            val result = SyscallJni.statfsSvc(path)
            when {
                result.size != 5 -> "error"
                result[0] != 0L -> "errno${result[1]}"
                // Android NDK linux/magic.h, checked separately from the collector's lookup.
                result[2] == 0x01021994L -> "tmpfs"
                result[2] == 0x1cd1L -> "devpts"
                else -> "other"
            }
        }
        val states = mutableListOf<String>()
        fun metadata(path: String, terminal: Boolean = false) = try {
            val info = Os.lstat(path)
            val valid = if (terminal) OsConstants.S_ISCHR(info.st_mode) else OsConstants.S_ISDIR(info.st_mode)
            states += if (valid) "ok" else "wrongType"
            info.takeIf { valid }
        } catch (e: ErrnoException) {
            states += "errno${e.errno}"
            null
        }
        val (parent, child, system) = paths.map { metadata(it) }
        val node = metadata("${pair.childPoint}/ptmx", true)
        val reference = metadata("$control/ptmx", true)
        fun separate(candidate: StructStat?) = parent != null && candidate != null && system != null &&
            setOf(parent.st_dev, candidate.st_dev, system.st_dev).size == 3
        val distinct = separate(child)
        assertTrue(!separate(system))
        val paired = node != null && reference != null && node.st_dev == child?.st_dev &&
            reference.st_dev == system?.st_dev && node.st_rdev == reference.st_rdev
        val shape = types == listOf("tmpfs", "devpts", "devpts") && distinct && paired
        emit("types=${types.joinToString(",")} metadata=${states.joinToString(",")} " +
            "distinct=$distinct paired=$paired shape=$shape")
        if (args.getString("expectNativeShape") == "1") assertTrue(shape)
    }

    @Test fun compareViews() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("mountReview") == "1")
        assertEquals(inst.targetContext.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val db = BundledSignatureDb.db
        val module = db.paths.single { it.id == "path.hybridmount.module_dir" }.path
        for ((label, base) in mapOf("target" to module, "wifi" to "/sys/module/cfg80211",
            "bt" to "/sys/module/bluetooth", "overlay" to "/sys/module/overlay",
            "missing" to "/sys/module/detectany_missing_control")) {
            val state = listOf("", "/holders", "/sections", "/notes").joinToString(",") { directory(base + it) }
            emit("module=$label base,holders,sections,notes=$state")
        }

        val before = snapshot("mountinfo")
        val entries = MountInfoParser.parse(before.orEmpty())
        val etc = "/system/etc"
        val target = entries.singleOrNull { it.mountPoint == etc }
        val tuple = requireNotNull(db.mountPair)
        val stats = snapshot("mountstats")
        fun observed(point: String, type: String) = stats?.count {
            it == "device ${tuple.source} mounted on $point with fstype $type"
        }
        val overlay = observed(etc, "overlay")
        val parent = observed(tuple.parentPoint, tuple.parentType)
        val child = observed(tuple.childPoint, tuple.childType)
        emit("statsReadable=${!stats.isNullOrEmpty()} overlay=$overlay parent=$parent child=$child")

        val paths = listOf(etc, "$etc/hosts", "$etc/fonts.xml", "/system/bin/sh")
        val views = paths.map(::view)
        val ordinary = listOf("/system/framework", "/system/framework/framework.jar",
            "/system/framework/services.jar").map(::view)
        val stable = before != null && before == snapshot("mountinfo") && entries.size == before.size &&
            entries.all { it.mountId > 0 } && entries.map { it.mountId }.distinct().size == entries.size
        val samples = views.take(3)
        val control = views.last()
        val same = samples.all { it.state == "ok" && it.id == samples.first().id }
        val split = same && control.state == "ok" && control.id != samples.first().id
        // Compare within this snapshot. An overlay may present different st_dev for files and directories.
        fun describe(label: String, group: List<View>) {
            val states = group.joinToString(",") { it.state }
            if (group.any { it.state != "ok" }) {
                emit("$label=$states")
                return
            }
            val oneMount = group.map { it.id }.distinct().size == 1
            val filePair = group[1].device == group[2].device
            val directoryDiffers = group.drop(1).all { it.device != group.first().device }
            emit("$label=$states oneMount=$oneMount filePair=$filePair directoryDiffers=$directoryDiffers")
        }
        describe("etc", samples)
        describe("framework", ordinary)
        val controlMount = entries.singleOrNull { it.mountId == control.id }
        val controlLinked = stable && controlMount != null && controlMount.mountPoint in setOf("/", "/system") &&
            controlMount.fstype != "overlay"
        val linked = stable && same && target != null && target.mountId == samples.first().id &&
            target.fstype == "overlay" && target.source == tuple.source &&
            db.overlaySources[target.source] == tuple.framework
        emit("stable=$stable split=$split linked=$linked controlLinked=$controlLinked")
        if (args.getString("expectOverlayView") == "1") {
            assertEquals(1, overlay)
            assertTrue(linked && split && controlLinked)
        }
        if (args.getString("expectNativeView") == "1") {
            val p = entries.single { it.mountPoint == tuple.parentPoint }
            val c = entries.single { it.mountPoint == tuple.childPoint }
            assertTrue(stable && p.mountId == c.parentId)
            assertTrue(p.source == tuple.source && c.source == tuple.source)
            assertEquals(tuple.parentType, p.fstype)
            assertEquals(tuple.childType, c.fstype)
            assertEquals(1, parent)
            assertEquals(1, child)
        }
    }
}
