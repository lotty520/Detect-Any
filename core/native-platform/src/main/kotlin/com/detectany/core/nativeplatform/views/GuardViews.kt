package com.detectany.core.nativeplatform.views

import android.content.Context
import android.content.pm.PackageManager
import com.detectany.core.nativeplatform.GuardJni
import com.detectany.core.nativeplatform.ProbeJni
import java.io.DataInputStream
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

/** Read only the installed host's own base APK and process. No scoring or response actions. */
object GuardViews {
    private const val BASELINE_SIZE = 36
    private const val STATUS_LIMIT = 64 * 1024

    fun baseline(context: Context): ByteArray? =
        readBaseline({ context.assets.open("guard-v1.bin") }, GuardJni::decodeBaseline)

    /** An absent asset is unconfigured. Failure after opening must never look like absence. */
    internal fun readBaseline(open: () -> InputStream, decode: (ByteArray) -> ByteArray?): ByteArray? {
        val stream = try {
            open()
        } catch (_: FileNotFoundException) {
            return null
        }
        val bytes = ByteArray(BASELINE_SIZE)
        DataInputStream(stream).use {
            it.readFully(bytes)
            if (it.read() != -1) throw IOException("Invalid baseline length")
        }
        return decode(bytes)?.takeIf { it.size == BASELINE_SIZE } ?: throw IOException("Invalid baseline")
    }

    @Suppress("DEPRECATION")
    fun signingCertificate(context: Context): ByteArray {
        val pm = context.packageManager
        val signatures = if (android.os.Build.VERSION.SDK_INT >= 28) {
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo?.apkContentsSigners
        } else {
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
        }
        val cert = signatures?.singleOrNull() ?: error("expected one current signer")
        return cert.toByteArray()
    }

    fun computeSignatureDigest(context: Context): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(signingCertificate(context))

    fun computeDexCrc(context: Context): Long {
        val apk = context.applicationInfo.sourceDir ?: error("no sourceDir")
        ZipFile(apk).use { zip ->
            val crcs = ArrayList<Long>()
            for (entry in zip.entries()) {
                if (Thread.currentThread().isInterrupted) throw InterruptedException()
                if (isDexEntry(entry.name)) crcs.add(entry.crc)
            }
            return aggregateDexCrc(crcs)
        }
    }

    // Match the build's classes[0-9]*[.]dex exactly without a Matcher per APK entry.
    fun isDexEntry(name: String): Boolean {
        if (!name.startsWith("classes") || !name.endsWith(".dex")) return false
        for (i in 7 until name.length - 4) if (name[i] !in '0'..'9') return false
        return true
    }

    // Same ordering and little-endian encoding as guardDexCrc in the shared build script.
    fun aggregateDexCrc(values: List<Long>): Long {
        require(values.isNotEmpty() && values.all { it in 0..0xffffffffL })
        val digest = java.util.zip.CRC32()
        for (value in values.sorted()) {
            for (shift in 0..24 step 8) digest.update((value ushr shift).toInt())
        }
        return digest.value
    }

    fun readTracerPid(): Long {
        val status = ProbeJni.readSelfFile("/proc/self/status", STATUS_LIMIT + 1) ?: return -1
        return parseStatus(status)
    }

    internal fun parseStatus(status: ByteArray): Long {
        if (status.size > STATUS_LIMIT) return -1
        val field = status.toString(Charsets.ISO_8859_1).lineSequence()
            .singleOrNull { it.startsWith("TracerPid:") }?.substringAfter(':')?.trim() ?: return -1
        if (field.isEmpty() || field.any { it !in '0'..'9' }) return -1
        return field.toLongOrNull() ?: -1
    }
}
