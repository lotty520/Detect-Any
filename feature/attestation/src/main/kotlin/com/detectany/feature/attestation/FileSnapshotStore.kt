package com.detectany.feature.attestation

import java.io.File

/**
 * 磁盘快照（app 私有目录；2026-12-14 审计修复）。
 * 此前装配层用的是 NoopSnapshotStore——离线即空集，「离线快照兜底」只存在于 spec 与单测里。
 * 落盘后离线仍可用最近一次成功拉取的列表（受 [CrlStore] 的陈旧上限约束）。
 * 原子写（tmp + rename）；读取有上限；缺失/损坏返回 null；永不抛出。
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
            // POSIX rename 原子替换：读方要么看到旧快照、要么看到新快照，不会读到半截
            if (!tmp.renameTo(file)) tmp.delete()
        }
    }

    companion object {
        const val DEFAULT_MAX_BYTES = 1 shl 20
    }
}
