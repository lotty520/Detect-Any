package com.detectany.online

import java.io.File
import java.security.MessageDigest

/** Hash the installed, signed, standalone APK. Never treat a base split as a whole app. */
internal fun installedApkDigest(base: File, split: Boolean, checkpoint: () -> Unit): ByteArray? {
    if (split) return null
    val size = base.length()
    if (size <= 0L) return null
    val sha = MessageDigest.getInstance("SHA-256")
    val block = ByteArray(64 * 1024)
    try {
        base.inputStream().use { input ->
            var remaining = size
            while (remaining > 0L) {
                checkpoint()
                val n = input.read(block, 0, minOf(remaining, block.size.toLong()).toInt())
                if (n <= 0) return null
                sha.update(block, 0, n)
                remaining -= n
            }
            checkpoint()
            if (input.read() != -1 || base.length() != size) return null
        }
    } finally {
        block.fill(0)
    }
    val digits = "0123456789abcdef"
    val hash = sha.digest()
    return ByteArray(64) { i ->
        val byte = hash[i / 2].toInt()
        digits[if (i % 2 == 0) (byte ushr 4) and 15 else byte and 15].code.toByte()
    }
}
