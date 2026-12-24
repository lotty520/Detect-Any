package com.detectany.collectors.fsprobe

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.detectany.core.model.SignatureEntries
import java.io.File
import java.io.IOException

/** Only directories and character devices are relevant. Never open a terminal device. */
internal data class MountNode(val device: Long, val characterDevice: Long? = null)

private fun nodeAt(path: String): MountNode? {
    val st = Os.lstat(path)
    return when {
        OsConstants.S_ISDIR(st.st_mode) -> MountNode(st.st_dev)
        OsConstants.S_ISCHR(st.st_mode) -> MountNode(st.st_dev, st.st_rdev)
        else -> null
    }
}

private fun descriptorMount(path: String): Long? {
    // NDK asm-generic/fcntl.h on both ARM ABIs. OsConstants exposes this only from API 27.
    val closeOnExec = if (android.os.Build.VERSION.SDK_INT >= 27) OsConstants.O_CLOEXEC else 0x80000
    val flags = OsConstants.O_RDONLY or closeOnExec or OsConstants.O_NONBLOCK or OsConstants.O_NOFOLLOW
    val fd = Os.open(path, flags, 0)
    try {
        return ParcelFileDescriptor.dup(fd).use { copy ->
            File("/proc/self/fdinfo/${copy.fd}").useLines { lines ->
                lines.filter { it.startsWith("mnt_id:") }.singleOrNull()
                    ?.substringAfter(':')?.trim()?.toLongOrNull()?.takeIf { it > 0 }
            }
        }
    } finally {
        Os.close(fd)
    }
}

internal inline fun <T> readMountView(read: () -> T): T? = try {
    read()
} catch (_: IOException) {
    null
} catch (_: ErrnoException) {
    null
} catch (_: SecurityException) {
    null
}

/** ROOT-FR-014. Paths opened by the process are fixed, never supplied by a remote source label. */
class MountViewProbe internal constructor(
    private val node: (String) -> MountNode?,
    private val mountId: (String) -> Long?,
    private val stats: () -> List<String>,
) {
    constructor() : this(::nodeAt, ::descriptorMount, {
        File("/proc/self/mountstats").useLines { lines ->
            lines.filter { it.startsWith("device ") }.toList()
        }
    })

    internal fun nativeShape(pair: SignatureEntries.MountPair, type: (String) -> Long?): Boolean {
        // Only this public layout is approved for live metadata sampling.
        if (pair.parentPoint != "/debug_ramdisk" || pair.childPoint != "${pair.parentPoint}/pts" ||
            pair.parentType != "tmpfs" || pair.childType != "devpts") return false
        val control = "/dev/pts"
        return readMountView {
            if (type(pair.childPoint) != DEVPTS_MAGIC || type(pair.parentPoint) != TMPFS_MAGIC ||
                type(control) != DEVPTS_MAGIC) return@readMountView false
            val parent = node(pair.parentPoint) ?: return@readMountView false
            val child = node(pair.childPoint) ?: return@readMountView false
            val system = node(control) ?: return@readMountView false
            if (listOf(parent, child, system).any { it.characterDevice != null } ||
                setOf(parent.device, child.device, system.device).size != 3) return@readMountView false
            val pts = node("${pair.childPoint}/ptmx") ?: return@readMountView false
            val reference = node("$control/ptmx") ?: return@readMountView false
            pts.device == child.device && reference.device == system.device &&
                pts.characterDevice != null && pts.characterDevice == reference.characterDevice
        } == true
    }

    internal fun statistics() = readMountView(stats).orEmpty()

    internal fun matches(rows: List<String>, source: String, target: String, type: String): Boolean {
        val marker = " mounted on $target with fstype "
        return rows.singleOrNull { marker in it } == "device $source$marker$type"
    }

    internal fun overlayView(
        entries: List<MountEntry>,
        source: String,
        unchanged: () -> Boolean,
    ): Boolean = readMountView {
        val target = entries.filter { it.mountPoint == SYSTEM_ETC }
        if (target.size > 1 || target.any { it.source != source || it.fstype != "overlay" } ||
            entries.any { it.mountId <= 0 } || entries.distinctBy { it.mountId }.size != entries.size
        ) return@readMountView false
        val id = mountId(SYSTEM_ETC) ?: return@readMountView false
        // An omitted row may be recovered, but never contradict another visible mount.
        val owner = entries.singleOrNull { it.mountId == id }
        if (owner != target.singleOrNull() ||
            mountId("$SYSTEM_ETC/hosts") != id || mountId("$SYSTEM_ETC/fonts.xml") != id
        ) return@readMountView false
        val control = mountId("/system/bin/sh") ?: return@readMountView false
        val base = entries.singleOrNull { it.mountId == control } ?: return@readMountView false
        id != control && (base.mountPoint == "/" || base.mountPoint == "/system") &&
            base.fstype != "overlay" && unchanged()
    } == true
}

internal const val TMPFS_MAGIC = 0x01021994L
private const val DEVPTS_MAGIC = 0x1cd1L
internal const val OVERLAY_MAGIC = 0x794c7630L
