package com.detectany.feature.attestation

import java.io.File

/**
 * Keep bounded snapshots in app-private storage and return null on read failure.
 */
class FileSnapshotStore(
    private val file: File,
    private val maxBytes: Int = DEFAULT_MAX_BYTES,
) : CrlStore.SnapshotStore {

    override fun load(): CrlStore.SnapshotStore.Snapshot? = runCatching {
        val size = file.length()
        if (!file.isFile || size <= 0 || size > maxBytes) return null
        val body = file.readText(Charsets.UTF_8)
        if (body.isBlank()) {
            null
        } else {
            CrlStore.SnapshotStore.Snapshot(body, file.lastModified().takeIf { it > 0 })
        }
    }.getOrNull()

    override fun save(body: String) {
        runCatching {
            if (body.toByteArray(Charsets.UTF_8).size > maxBytes) return@runCatching
            val dir = file.absoluteFile.parentFile
            if (dir != null && !dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return@runCatching
            val tmp = File(dir, file.name + ".tmp")
            tmp.writeText(body, Charsets.UTF_8)
            // Atomic replacement ensures readers see a complete old or new file.
            if (!tmp.renameTo(file)) tmp.delete()
        }
    }

    companion object {
        const val DEFAULT_MAX_BYTES = 1 shl 20
    }
}
