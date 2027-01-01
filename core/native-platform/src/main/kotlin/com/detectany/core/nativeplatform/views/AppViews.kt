package com.detectany.core.nativeplatform.views

import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/** Single visible package only. Callers retain paths and certificate digests locally. */
object AppViews {
    class Visible(val cert: String?, val path: String?)
    private const val CHUNK = 64 * 1024

    fun query(pm: PackageManager, name: String, signing: Boolean): Visible? {
        @Suppress("DEPRECATION")
        val flags = when {
            !signing -> 0
            Build.VERSION.SDK_INT >= 28 -> PackageManager.GET_SIGNING_CERTIFICATES
            else -> PackageManager.GET_SIGNATURES
        }
        val info = try {
            pm.getPackageInfo(name, flags)
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
        @Suppress("DEPRECATION")
        val cert = when {
            !signing -> null
            Build.VERSION.SDK_INT >= 28 -> info.signingInfo?.apkContentsSigners?.firstOrNull()
            else -> info.signatures?.firstOrNull()
        }
        val digest = cert?.let {
            MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString("") { b -> "%02x".format(b) }
        }
        return Visible(digest, info.applicationInfo?.sourceDir)
    }

    /** Owned by one scan. Exhaustion fails the slot instead of silently accepting partial data. */
    class Budget(private var remaining: Long, private val checkpoint: () -> Unit) {
        constructor(remaining: Long) : this(remaining, {})
        class Exhausted : IllegalStateException("Content budget exceeded")
        internal fun consume(count: Int) {
            checkpoint()
            remaining -= count
            if (remaining < 0) throw Exhausted()
        }
    }

    fun scan(apkPath: String, probes: List<String>, budget: Budget? = null): Set<String> {
        val f = java.io.File(apkPath)
        if (!f.isFile || probes.isEmpty()) return emptySet()
        val maxLen = probes.maxOf { it.length }
        val found = mutableSetOf<String>()
        java.io.BufferedInputStream(java.io.FileInputStream(f), CHUNK).use { input ->
            var tail = ByteArray(0)
            val buf = ByteArray(CHUNK)
            while (found.size < probes.size) {
                if (budget != null && Thread.currentThread().isInterrupted) throw InterruptedException()
                val n = input.read(buf)
                if (n <= 0) break
                budget?.consume(n)
                // ISO-8859-1 maps each byte to one character across the overlap window.
                val window = tail + buf.copyOf(n)
                val wtxt = String(window, Charsets.ISO_8859_1)
                for (p in probes) {
                    if (p !in found && wtxt.contains(p)) found += p
                }
                tail = window.copyOfRange(maxOf(0, window.size - (maxLen - 1)), window.size)
            }
        }
        return found
    }
}
