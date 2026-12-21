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

/** Exercise disk-backed revocation snapshots. */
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
        assertNull(store.load(), "Return null when the snapshot directory is absent")
        store.save("""{"entries":{}}""")
        val snap = store.load() ?: error("Expected to read the saved snapshot")
        assertEquals("""{"entries":{}}""", snap.body)
        assertNotNull(snap.savedAtMs)
        assertTrue(abs(snap.savedAtMs!! - System.currentTimeMillis()) < 60_000, "Use the file modification time as the save time")
        // No temporary files after replacement.
        assertEquals(listOf("status.json"), File(dir, "crl").list()!!.toList())
        // Overwrite the current snapshot.
        store.save("""{"entries":{"aa":{"status":"REVOKED"}}}""")
        assertEquals("""{"entries":{"aa":{"status":"REVOKED"}}}""", store.load()!!.body)
    }

    @Test
    fun missingBlankAndCorruptFilesAreIgnored() {
        val file = File(dir, "status.json")
        assertNull(FileSnapshotStore(file).load())
        file.writeText("   ")
        assertNull(FileSnapshotStore(file).load())
        // Only check safe reads here. CrlStore handles invalid data.
        file.writeBytes(byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00))
        assertNotNull(FileSnapshotStore(file).load(), "Leave content validation to the parser")
    }

    @Test
    fun oversizedSnapshotIsNeitherReadNorWritten() {
        val file = File(dir, "status.json")
        file.writeText("x".repeat(65))
        assertNull(FileSnapshotStore(file, maxBytes = 64).load())
        file.delete()
        FileSnapshotStore(file, maxBytes = 64).save("y".repeat(65))
        assertTrue(!file.exists(), "Do not persist oversized responses")
    }
}
