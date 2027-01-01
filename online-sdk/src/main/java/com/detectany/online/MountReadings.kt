package com.detectany.online

import com.detectany.core.nativeplatform.*
import com.detectany.core.nativeplatform.views.readMountMetadata
import com.detectany.core.nativeplatform.views.readMountView
import com.detectany.protocol.ObservationV4.*
import com.detectany.sdk.internal.procLines
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.X509Certificate

/** Raw fixed-source snapshots. No table lookup or vendor-specific filtering. */
internal class MountReadings(
    private val lines: (String) -> List<String> = { File(it).procLines(4 * 1024 * 1024, 65536) },
    private val metadata: ((String, String) -> Unit) -> Unit = { emit ->
        NativePlatform.ensureLoaded()
        for (point in listOf("/dev", "/proc", "/sys", "/dev/pts")) {
            val stat = readMountView { JniSyscallBackend.statSvc(point) } as? StatOutcome.Ok ?: continue
            emit("dev:$point", stat.dev.toString())
        }
        for (path in listOf("/", "/data", "/system", "/vendor", "/product", "/debug_ramdisk",
            "/debug_ramdisk/pts", "/dev/pts", "/system/etc")) {
            val result = readMountView { SyscallJni.statfsSvc(path) } ?: continue
            if (result.size == 5 && result[0] == 0L && result[1] == 0L)
                emit("type:$path", result[2].toString())
        }
        readMountMetadata(emit)
    }
) {
    fun read(checkpoint: () -> Unit): Reading {
        val rows = mutableListOf<Row>()
        fun emit(key: String, value: String) {
            checkpoint()
            val bytes = value.toByteArray()
            if (rows.size >= Field.MOUNT.maxRows || bytes.size !in 1..Field.MOUNT.maxBytes)
                throw IOException("Mount budget")
            rows.add(Row(key, bytes))
        }
        fun snapshot(path: String): List<String>? {
            checkpoint()
            return try {
                readMountView { lines(path) }
            } catch (cancelled: java.util.concurrent.CancellationException) {
                throw cancelled
            } catch (overflow: IllegalStateException) {
                throw IOException("Proc snapshot unavailable", overflow)
            }
        }
        val first = snapshot("/proc/self/mountinfo")
        first?.forEachIndexed { index, line -> emit("info:$index", line) }
        snapshot("/proc/filesystems")?.forEachIndexed { index, line -> emit("fs:$index", line) }
        // Pack consecutive device lines without dropping any duplicate or changing their order.
        val block = StringBuilder()
        var size = 0
        var index = 0
        for (line in snapshot("/proc/self/mountstats").orEmpty()) {
            if (!line.startsWith("device ")) continue
            val length = line.toByteArray().size
            if (size > 0 && size + 1 + length > Field.MOUNT.maxBytes) {
                emit("stats:${index++}", block.toString())
                block.setLength(0)
                size = 0
            }
            if (size > 0) { block.append('\n'); size++ }
            block.append(line)
            size += length
        }
        if (size > 0) emit("stats:$index", block.toString())
        checkpoint()
        metadata(::emit)
        if (!first.isNullOrEmpty()) snapshot("/proc/self/mountinfo")?.let {
            emit("stable", if (first == it) "1" else "0")
        }
        return Reading(when {
            first != null -> State.COMPLETE
            rows.isEmpty() -> State.UNAVAILABLE
            else -> State.PARTIAL
        }, rows)
    }
}

internal fun systemCertificates(source: (() -> KeyStore)?, checkpoint: () -> Unit): Reading {
    val unavailable = Reading(State.UNAVAILABLE, emptyList())
    if (source == null) return unavailable
    val store: KeyStore
    val aliases = try {
        store = source()
        store.aliases()
    } catch (_: GeneralSecurityException) {
        return unavailable
    } catch (_: IOException) {
        return unavailable
    } catch (_: SecurityException) {
        return Reading(State.RESTRICTED, emptyList())
    }
    return certificateRows(aliases, checkpoint) { alias ->
        (store.getCertificate(alias) as? X509Certificate)?.encoded
    }
}

internal fun certificateRows(aliases: java.util.Enumeration<String>, checkpoint: () -> Unit,
    certificate: (String) -> ByteArray?): Reading {
    val rows = mutableListOf<Row>()
    var limited = false
    for (alias in aliases) {
        checkpoint()
        if (!alias.startsWith("system:")) continue
        val bytes = try {
            certificate(alias)
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: SecurityException) {
            null
        }
        if (bytes == null) {
            limited = true
            continue
        }
        if (rows.size == Field.CERTIFICATE.maxRows || bytes.size > Field.CERTIFICATE.maxBytes)
            throw IOException("Certificate budget")
        rows.add(Row("system:${rows.size}", bytes))
    }
    if (rows.isEmpty()) return Reading(State.UNAVAILABLE, emptyList())
    return Reading(if (limited) State.PARTIAL else State.COMPLETE, rows)
}
