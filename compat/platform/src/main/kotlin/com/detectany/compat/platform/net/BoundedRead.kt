package com.detectany.compat.platform.net

import java.io.InputStream

/**
 * 有界读取（minSdk 24 安全）。
 *
 * 2026-12-14 审计修复：`InputStream.readNBytes(int)` 是 API 33 才有的方法——低版本上
 * 直接方法引用抛 NoSuchMethodError，被上层 runCatching 吞掉后，CRL 拉取与特征热更新的
 * 在线通道在 API 24–32 整体失效且无任何提示。
 */
object BoundedRead {

    /** 读至多 [maxBytes] 字节；流更长时只取前 maxBytes（调用方以 size == maxBytes 判超限）。 */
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
