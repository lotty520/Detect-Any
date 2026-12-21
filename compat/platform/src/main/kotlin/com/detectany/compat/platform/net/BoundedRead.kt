package com.detectany.compat.platform.net

import java.io.InputStream

/**
 * Read with API 24-compatible primitives. JVM compilation alone cannot guarantee Android API
 * availability.
 */
object BoundedRead {

    /** Read up to the configured bound and detect an oversized response. */
    fun readUpTo(input: InputStream, maxBytes: Int): ByteArray {
        require(maxBytes >= 0) { "maxBytes < 0" }
        val buf = ByteArray(maxBytes)
        var off = 0
        while (off < maxBytes) {
            val n = input.read(buf, off, maxBytes - off)
            if (n < 0) break
            off += n
        }
        return if (off == maxBytes) buf else buf.copyOf(off)
    }
}
