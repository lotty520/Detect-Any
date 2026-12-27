package com.detectany.sdk.internal

import java.io.ByteArrayOutputStream
import java.io.File

/** Proc files need a streaming limit. Their File.length() does not describe the snapshot. */
internal fun File.procBytes(limit: Int): ByteArray = inputStream().use { input ->
    val buffer = ByteArray(16384)
    val out = ByteArrayOutputStream(buffer.size)
    while (true) {
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        val n = input.read(buffer)
        if (n == -1) break
        check(n > 0 && n <= limit - out.size()) { "Proc snapshot budget" }
        out.write(buffer, 0, n)
    }
    out.toByteArray()
}

internal fun File.procLines(limit: Int, rows: Int): List<String> =
    procBytes(limit).inputStream().bufferedReader().useLines { lines ->
        lines.take(rows + 1).toList().also { check(it.size <= rows) }
    }
