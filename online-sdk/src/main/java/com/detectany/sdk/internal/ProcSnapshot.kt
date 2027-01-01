package com.detectany.sdk.internal

import java.io.File

/** Proc files need a streaming limit. Their File.length() does not describe the snapshot. */
internal fun File.procBytes(limit: Int): ByteArray = inputStream().use { input ->
    // Read into fixed chunks. Growing a contiguous stream repeatedly copied all previous rows.
    val chunks = ArrayList<ByteArray>()
    var buffer = ByteArray(16384)
    var used = 0
    var size = 0
    while (true) {
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        val n = input.read(buffer, used, buffer.size - used)
        if (n == -1) break
        check(n > 0 && n <= limit - size) { "Proc snapshot budget" }
        size += n
        used += n
        if (used == buffer.size) {
            chunks.add(buffer)
            buffer = ByteArray(buffer.size)
            used = 0
        }
    }
    if (chunks.size == 1 && used == 0) return@use chunks.single()
    ByteArray(size).also { snapshot ->
        chunks.forEachIndexed { index, bytes -> bytes.copyInto(snapshot, index * bytes.size) }
        buffer.copyInto(snapshot, size - used, 0, used)
    }
}

internal fun File.procLines(limit: Int, rows: Int): List<String> =
    procBytes(limit).inputStream().bufferedReader().useLines { lines ->
        lines.take(rows + 1).toList().also { check(it.size <= rows) }
    }
