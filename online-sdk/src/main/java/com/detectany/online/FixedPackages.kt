package com.detectany.online

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.IOException
import java.nio.ByteBuffer

/** Optional host-owned JNI data. Never load a path or a target from the network. */
internal object FixedPackages {
    private external fun snapshot(): ByteArray

    fun read(): PackageTable = try {
        System.loadLibrary("shark_packages")
        decode(snapshot())
    } catch (_: UnsatisfiedLinkError) {
        throw IOException("Unavailable package inputs")
    }

    fun decode(bytes: ByteArray): PackageTable {
        try {
            require(bytes.size in 16..524288)
            val data = DataInputStream(ByteArrayInputStream(bytes))
            require(data.readInt() == 0x44504b02)
            val revision = data.readInt()
            fun strings(maximum: Int): List<String> {
                val count = data.readUnsignedShort()
                require(count <= maximum)
                return List(count) {
                    val length = data.readUnsignedShort()
                    require(length in 1..4096 && length <= data.available())
                    val value = ByteArray(length)
                    data.readFully(value)
                    Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(value)).toString()
                }
            }
            val count = data.readUnsignedShort()
            require(count in 1..64)
            val apps = List(count) { PackageTable.Target(strings(64),strings(64),strings(64)) }
            val table = PackageTable(revision, apps, strings(64), strings(256).toSet(),
                strings(256).toSet(), strings(256).toSet(), strings(1).singleOrNull() ?: throw IOException("Missing fixed input"))
            require(data.available() == 0)
            return table
        } catch (_: IllegalArgumentException) {
            throw IOException("Invalid package inputs")
        } finally {
            bytes.fill(0)
        }
    }
}
