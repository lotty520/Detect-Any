package com.detectany.online

import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.NativePlatform
import com.detectany.core.nativeplatform.PathState
import com.detectany.protocol.ObservationV4.*
import java.io.File
import java.io.IOException

/** C4. No socket connections. Only read the permitted platform table and fixed file metadata. */
internal class EndpointReadings(private val api: Int,
    private val table: () -> java.io.BufferedReader = { File("/proc/net/unix").bufferedReader() },
    private val stat: (String) -> PathState = {
        NativePlatform.ensureLoaded()
        JniSyscallBackend.statSvc(it).state
    }) {
    fun read(): Reading {
        val rows = mutableListOf(Row("api",api.toString().toByteArray()))
        val paths = PathInputs.read(false)
        for (path in listOf(paths[1], paths[6])) {
            val state = try { stat(path) } catch (_: SecurityException) { PathState.INACCESSIBLE }
            rows.add(Row("file:$path",state.name.toByteArray()))
        }
        if (api !in 24..28) return Reading(State.PARTIAL, rows)
        val blocks = mutableListOf<Row>()
        val block = StringBuilder()
        var size = 0
        fun flush() {
            if (size == 0) return
            if (rows.size + blocks.size >= Field.ENDPOINT.maxRows) throw IOException("Table budget")
            blocks.add(Row("unix:${blocks.size}",block.toString().toByteArray()))
            block.setLength(0)
            size = 0
        }
        val spaces = Regex("\\s+")
        try {
            table().use { input ->
                if (input.readLine().isNullOrBlank()) return Reading(State.PARTIAL, rows)
                for ((index, line) in input.lineSequence().withIndex()) {
                    if (Thread.currentThread().isInterrupted) throw java.util.concurrent.CancellationException()
                    if (index >= 8192 || line.length > 4096) throw IOException("Table budget")
                    val name = line.trim().split(spaces, limit = 9).getOrNull(7) ?: continue
                    val length = name.toByteArray().size
                    if (length !in 1..Field.ENDPOINT.maxBytes) throw IOException("Name budget")
                    if (size + 1 + length > Field.ENDPOINT.maxBytes) flush()
                    if (size > 0) { block.append('\n'); size++ }
                    block.append(name)
                    size += length
                }
            }
            flush()
        } catch (_: IOException) {
            return Reading(State.PARTIAL, rows)
        } catch (_: SecurityException) {
            return Reading(State.PARTIAL, rows)
        }
        return Reading(State.COMPLETE,rows + blocks)
    }
}
