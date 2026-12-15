package com.detectany.compat.platform.net

import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** 2026-12-14 审计修复：readNBytes(API 33) 的 minSdk 24 替代实现——有界、分块、流式。 */
class BoundedReadTest {

    @Test
    fun readsWholeStreamWhenShorterThanCap() {
        assertEquals("hello", String(BoundedRead.readUpTo("hello".byteInputStream(), 64)))
    }

    @Test
    fun capsAtMaxBytes() {
        val data = ByteArray(10_000) { (it % 251).toByte() }
        val got = BoundedRead.readUpTo(data.inputStream(), 4096)
        assertEquals(4096, got.size)
        assertContentEquals(data.copyOf(4096), got)
    }

    @Test
    fun handlesTricklingStreams() {
        // 网络流每次 read 只交付一小段——必须循环读到上限或 EOF
        val data = ByteArray(300) { it.toByte() }
        val trickle = object : InputStream() {
            var pos = 0
            override fun read(): Int = if (pos < data.size) data[pos++].toInt() and 0xFF else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (pos >= data.size) return -1
                b[off] = data[pos++]
                return 1
            }
        }
        assertContentEquals(data, BoundedRead.readUpTo(trickle, 1024))
    }

    @Test
    fun emptyStreamAndZeroCap() {
        assertContentEquals(ByteArray(0), BoundedRead.readUpTo(ByteArray(0).inputStream(), 8))
        assertContentEquals(ByteArray(0), BoundedRead.readUpTo("abc".byteInputStream(), 0))
    }

    @Test
    fun negativeCapRejected() {
        assertFailsWith<IllegalArgumentException> { BoundedRead.readUpTo(ByteArray(0).inputStream(), -1) }
    }
}
