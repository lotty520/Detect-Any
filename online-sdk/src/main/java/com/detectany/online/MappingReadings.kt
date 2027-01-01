package com.detectany.online

import com.detectany.core.nativeplatform.*
import com.detectany.core.nativeplatform.views.MapEntry
import com.detectany.core.nativeplatform.views.MapsParser
import com.detectany.protocol.ObservationV4.*
import com.detectany.sdk.InstrumentTargets
import com.detectany.sdk.internal.EndpointWindow
import com.detectany.sdk.internal.procBytes
import java.io.File
import java.io.IOException

/** Keep a whole Unicode scalar within each strict UTF-8 row. */
internal fun textBlocks(text: String, maximum: Int): List<String> {
    val blocks = mutableListOf<String>()
    var start = 0
    var used = 0
    var index = 0
    while (index < text.length) {
        val code = text.codePointAt(index)
        val size = when (code) {
            0, in 0xd800..0xdfff -> throw IOException("Invalid text")
            in 1..127 -> 1
            in 128..2047 -> 2
            in 2048..65535 -> 3
            else -> 4
        }
        if (used + size > maximum) {
            blocks.add(text.substring(start,index))
            start = index
            used = 0
        }
        used += size
        index += Character.charCount(code)
    }
    if (index > start) blocks.add(text.substring(start))
    return blocks
}

/** No rule targets. Keep installation paths, file names and observations in memory for this round only. */
internal class MappingSample(val reading: Reading, val matchedPort: Int?)

internal class MappingReadings(
    private val installation: () -> Pair<String?,Array<String>?>,
    private val loaders: () -> List<String> = { ProbeJni.solist().toList() },
    private val mappings: () -> List<MapEntry> = {
        MapsParser.parseSnapshot(File("/proc/self/maps").procBytes(8 * 1024 * 1024))
    },
    private val dirty: (LongArray) -> Int = { ObservedSmaps.count(it,null) },
    private val visible: () -> Int = { ProbeJni.rwxSelfProbe() },
    private val descriptors: () -> List<String> = { ProbeJni.fdNames().toList() },
    private val process: () -> List<String> = { ProcSelfReads.readLines("/proc/self/maps") },
    private val threads: () -> List<String> = ProcSelfReads::threadComms,
    private val endpoint: InstrumentTargets.EndpointReader? = null,
    private val permitted: () -> Boolean = { false },
) {
    fun read(checkpoint: () -> Unit): Reading = sample(checkpoint).reading

    fun sample(checkpoint: () -> Unit): MappingSample {
        var port: Int? = null
        val rows = mutableListOf<Row>()
        var limited = false
        var remaining = 1024 * 1024
        fun put(name: String, value: String) {
            val data = value.toByteArray()
            remaining -= data.size + name.length + 4
            if (remaining < 0 || rows.size >= Field.MAPPING.maxRows) throw IOException("Mapping budget")
            rows.add(Row(name,data))
        }
        fun pack(name: String, data: List<String>) {
            val text = StringBuilder()
            for (item in data) {
                checkpoint()
                if (item.length > 16384 || text.length + item.length > remaining) throw IOException("Mapping budget")
                text.append(item.length).append(':').append(item)
            }
            textBlocks(text.toString(),Field.MAPPING.maxBytes).forEachIndexed { i, value -> put("$name:$i",value) }
        }
        fun capture(read: () -> List<String>): List<String> {
            checkpoint()
            return try {
                read()
            } catch (_: IOException) {
                limited = true
                emptyList()
            } catch (_: SecurityException) {
                limited = true
                emptyList()
            }
        }
        // The loader view must precede the mappings view to avoid a race on a new library.
        val linked = capture(loaders)
        checkpoint()
        val maps = try {
            mappings()
        } catch (_: SecurityException) {
            emptyList()
        } catch (_: IOException) {
            emptyList()
        } catch (cancelled: java.util.concurrent.CancellationException) {
            throw cancelled
        } catch (_: IllegalStateException) {
            emptyList()
        }
        if (maps.size > 16384 || linked.size > 1024) throw IOException("Snapshot budget")
        if (maps.isEmpty()) limited = true else {
            val first = hashSetOf<Long>()
            val addresses = maps.asSequence().filter { first.add(it.start) && it.executable &&
                it.path?.contains("libart") == true }.map { it.start }.sorted().toList().toLongArray()
            if (addresses.size > 1024) throw IOException("Page budget")
            checkpoint()
            val count = if (addresses.isEmpty()) 0 else dirty(addresses)
            if (count in 0..addresses.size) put("pages",count.toString()) else limited = true
            checkpoint()
            put("visibility",visible().toString())
            pack("fd",capture(descriptors))
            pack("loader",linked)
            val names = linkedMapOf<String,Int>()
            val regions = maps.map {
                val slot = it.path?.let { path -> names.getOrPut(path) { names.size + 1 } } ?: 0
                "${it.start.toString(16)},${it.end.toString(16)},${it.perms},$slot"
            }
            pack("region",regions)
            pack("path",names.keys.toList())
            val paths = capture {
                val (base, splits) = installation()
                if (base == null) emptyList() else listOf(base) + splits.orEmpty()
            }
            if (paths.size > 65) throw IOException("Installation budget")
            pack("installation",paths)
            if (linked.isEmpty() || paths.isEmpty()) limited = true
        }
        // Reuse the first usable C9 snapshot. Earlier unavailable reads remain explicit.
        var snapshot: List<String>? = null
        fun view(index: Int) {
            if (snapshot != null) return
            val value = capture(process)
            if (value.size > 16385) throw IOException("Process budget")
            if (value.any { it.isNotBlank() }) {
                pack("process$index",value)
                snapshot = value
            } else limited = true
        }
        fun names(index: Int) {
            val value = capture(threads)
            if (value.size > 16384) throw IOException("Thread budget")
            if (value.isEmpty()) limited = true
            pack("threads$index",value)
        }
        view(0)
        names(0)
        view(1)
        view(2)
        names(1)
        checkpoint()
        if (endpoint == null) {
            limited = true
            put("endpoint","unconfigured")
        } else {
            val result = EndpointWindow.observe(endpoint,permitted)
            checkpoint()
            if (result.quality != com.detectany.protocol.runtimetrial.Quality.QUALITY_OK) limited = true
            port = result.matchedPort
            put("endpoint","${result.quality.number},${result.transport.number}")
        }
        val reading = when {
            rows.isEmpty() -> Reading(State.UNAVAILABLE, emptyList())
            limited -> Reading(State.PARTIAL, rows)
            else -> Reading(State.COMPLETE, rows)
        }
        return MappingSample(reading,port)
    }
}
