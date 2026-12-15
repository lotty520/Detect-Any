package com.detectany.collectors.codeintegrity

import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** 任务 3.7 主机侧验证：字节序换算（GOT 槽位解析的前置）；prologue/GOT 比对在模拟器冒烟覆盖。 */
class IntegrityAnalyzerTest {

    @Test
    fun bytesToLongLittleEndian() {
        assertEquals(0x0102030405060708L, IntegrityAnalyzer.bytesToLong(byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1)))
        assertEquals(1L, IntegrityAnalyzer.bytesToLong(byteArrayOf(1)))
        assertEquals(0L, IntegrityAnalyzer.bytesToLong(byteArrayOf()))
    }

    @Test
    fun bytesToLongZeroSlot() {
        assertEquals(0L, IntegrityAnalyzer.bytesToLong(ByteArray(8)))
    }
}

/** 2026-12-14 审计修复：C7 磁盘参照用 APK 条目 (size, CRC32) 固定——旧实现只比尺寸。 */
class ReferenceStampTest {

    private lateinit var dir: File

    @BeforeTest
    fun mk() {
        dir = Files.createTempDirectory("da-c7-ref-").toFile()
    }

    @AfterTest
    fun rm() {
        dir.deleteRecursively()
    }

    private fun write(name: String, bytes: ByteArray): File = File(dir, name).apply { writeBytes(bytes) }

    @Test
    fun sameSizeDifferentBytesIsNotTheSameReference() {
        val original = write("lib.so", ByteArray(4096) { it.toByte() })
        val stamp = ReferenceStamp.of(original) ?: error("stamp")
        assertEquals(4096L, stamp.size)

        // 同尺寸、内容不同（旧实现的盲区：陈旧缓存/被改字节与 APK 条目同尺寸即被采信）
        assertFalse(ReferenceStamp.of(write("cache.so", ByteArray(4096) { (it + 1).toByte() })) == stamp)
        // 单字节差异也算不同
        val oneByte = original.readBytes().also { it[2048] = (it[2048] + 1).toByte() }
        assertFalse(ReferenceStamp.of(write("one.so", oneByte)) == stamp)
        // 截断 / 加长
        assertFalse(ReferenceStamp.of(write("trunc.so", ByteArray(4095))) == stamp)
        assertFalse(ReferenceStamp.of(write("long.so", ByteArray(4097))) == stamp)
    }

    @Test
    fun identicalBytesAndMissingFiles() {
        val original = write("lib.so", ByteArray(70_000) { (it * 31).toByte() }) // 跨多个 64KB 读块
        val stamp = ReferenceStamp.of(original) ?: error("stamp")
        assertEquals(stamp, ReferenceStamp.of(write("copy.so", original.readBytes())))
        assertNull(ReferenceStamp.of(File(dir, "missing.so")))
        assertNull(ReferenceStamp.of(dir), "目录不是参照")
        // 空文件：印章可算，但与任何非空条目不等
        val empty = ReferenceStamp.of(write("empty.so", ByteArray(0))) ?: error("stamp")
        assertEquals(0L, empty.size)
        assertTrue(empty != stamp)
    }
}
