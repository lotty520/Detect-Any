package com.detectany.core.nativeplatform.views

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.IOException

/** Only directories and character devices are relevant. Never open a terminal device. */
data class MountNode(val device: Long, val characterDevice: Long? = null)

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

inline fun <T> readMountView(read: () -> T): T? = try {
    read()
} catch (_: IOException) {
    null
} catch (_: ErrnoException) {
    null
} catch (_: SecurityException) {
    null
}

/** Fixed metadata reads only. Never open a device node or accept a caller-provided path. */
fun readMountMetadata(emit: (String, String) -> Unit) {
    for (path in listOf("/debug_ramdisk", "/debug_ramdisk/pts", "/dev/pts", "/debug_ramdisk/pts/ptmx", "/dev/pts/ptmx")) {
        val node = readMountView { nodeAt(path) } ?: continue
        emit("node:$path", node.device.toString() + (node.characterDevice?.let { ",$it" } ?: ""))
    }
    for (path in listOf("/system/etc", "/system/etc/hosts", "/system/etc/fonts.xml", "/system/bin/sh")) {
        val id = readMountView { descriptorMount(path) } ?: continue
        emit("mount:$path", id.toString())
    }
}

/** ROOT-FR-014. Paths opened by the process are fixed, never supplied by a remote source label. */
class MountViewProbe(
    private val node: (String) -> MountNode?,
    private val mountId: (String) -> Long?,
    private val stats: () -> List<String>,
) {
    constructor(stats: () -> List<String>) : this(::nodeAt, ::descriptorMount, stats)

    constructor() : this({
        File("/proc/self/mountstats").useLines { lines ->
            lines.filter { it.startsWith("device ") }.toList()
        }
    })

    fun nativeShape(
        parentPoint: String, parentType: String, childPoint: String, childType: String, type: (String) -> Long?,
    ): Boolean {
        // Only this public layout is approved for live metadata sampling.
        if (parentPoint != "/debug_ramdisk" || childPoint != "${parentPoint}/pts" ||
            parentType != "tmpfs" || childType != "devpts") return false
        val control = "/dev/pts"
        return readMountView {
            if (type(childPoint) != DEVPTS_MAGIC || type(parentPoint) != TMPFS_MAGIC ||
                type(control) != DEVPTS_MAGIC) return@readMountView false
            val parent = node(parentPoint) ?: return@readMountView false
            val child = node(childPoint) ?: return@readMountView false
            val system = node(control) ?: return@readMountView false
            if (listOf(parent, child, system).any { it.characterDevice != null } ||
                setOf(parent.device, child.device, system.device).size != 3) return@readMountView false
            val pts = node("${childPoint}/ptmx") ?: return@readMountView false
            val reference = node("$control/ptmx") ?: return@readMountView false
            pts.device == child.device && reference.device == system.device &&
                pts.characterDevice != null && pts.characterDevice == reference.characterDevice
        } == true
    }

    fun statistics() = readMountView(stats).orEmpty()

    fun matches(rows: List<String>, source: String, target: String, type: String): Boolean {
        val marker = " mounted on $target with fstype "
        return rows.singleOrNull { marker in it } == "device $source$marker$type"
    }

    fun overlayView(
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

const val TMPFS_MAGIC = 0x01021994L
private const val DEVPTS_MAGIC = 0x1cd1L
const val OVERLAY_MAGIC = 0x794c7630L
