package com.detectany.feature.attestation

import java.io.File
import kotlin.io.path.createTempDirectory
import kotlin.math.abs
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** 2026-12-14 审计修复：吊销列表快照落盘（此前装配层为 Noop——离线即空集）。 */
class FileSnapshotStoreTest {

    private lateinit var dir: File

    @BeforeTest
    fun mk() {
        dir = createTempDirectory("da-snap-").toFile()
    }

    @AfterTest
    fun rm() {
        dir.deleteRecursively()
    }

    @Test
    fun saveThenLoadRoundTrips() {
        val store = FileSnapshotStore(File(dir, "crl/status.json"))
        assertNull(store.load(), "未写过（目录都不存在）必须返回 null 而非抛出")
        store.save("""{"entries":{}}""")
        val snap = store.load() ?: error("快照应可读回")
        assertEquals("""{"entries":{}}""", snap.body)
        assertNotNull(snap.savedAtMs)
        assertTrue(abs(snap.savedAtMs!! - System.currentTimeMillis()) < 60_000, "保存时刻取文件 mtime")
        // 原子写不残留 tmp
        assertEquals(listOf("status.json"), File(dir, "crl").list()!!.toList())
        // 覆盖写
        store.save("""{"entries":{"aa":{"status":"REVOKED"}}}""")
        assertEquals("""{"entries":{"aa":{"status":"REVOKED"}}}""", store.load()!!.body)
    }

    @Test
    fun missingBlankAndCorruptFilesAreIgnored() {
        val file = File(dir, "status.json")
        assertNull(FileSnapshotStore(file).load())
        file.writeText("   ")
        assertNull(FileSnapshotStore(file).load())
        // 非法 UTF-8 / 半截内容由 CrlStore.parse 兜底；此处只验「不抛」
        file.writeBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00))
        assertNotNull(FileSnapshotStore(file).load(), "读取层不解释正文，交由 parse 判定")
    }

    @Test
    fun oversizedSnapshotIsNeitherReadNorWritten() {
        val file = File(dir, "status.json")
        file.writeText("x".repeat(65))
        assertNull(FileSnapshotStore(file, maxBytes = 64).load())
        file.delete()
        FileSnapshotStore(file, maxBytes = 64).save("y".repeat(65))
        assertTrue(!file.exists(), "超限正文不得落盘")
    }
}
