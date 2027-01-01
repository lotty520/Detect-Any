package com.detectany.online

import android.content.Context
import android.os.Build
import com.detectany.core.nativeplatform.views.screen.DebugViews
import com.detectany.core.nativeplatform.views.screen.ScreenTable
import com.detectany.protocol.ObservationV4.*
import com.detectany.sdk.internal.procBytes
import java.io.File
import java.io.IOException

/** Snapshot the non-callback platform fields without looking for tool names. */
internal fun displaySnapshot(app: Context, panel: Reading): Reading {
    val rows = panel.rows.toMutableList()
    val debug = DebugViews.read(app,includePower = false)
    fun add(key: String, value: Any?) {
        if (value != null) rows.add(Row(key,value.toString().toByteArray()))
    }
    add("developer",debug.developer)
    add("usb",debug.usb)
    add("wireless",debug.wireless)
    add("debuggable",debug.debuggable)
    add("attached",debug.attached)
    if (rows.none { it.key() == "api" }) add("api",Build.VERSION.SDK_INT)
    val status = if (Build.VERSION.SDK_INT !in 24..28) "restricted" else try {
        val data = File("/proc/net/unix").procBytes(ScreenTable.BYTES)
        val lines = data.toString(Charsets.ISO_8859_1).reader().readLines()
        val columns = Regex("\\s+")
        if (lines.isEmpty()) "unknown"
        else if (lines.size > ScreenTable.LINES || lines.any { it.length > ScreenTable.LINE }) "truncated"
        else {
            val names = lines.mapNotNull {
                val row = it.trimStart().split(columns,limit=8)
                if (row.size == 8 && row[0].endsWith(':') && row[6].toLongOrNull() != null) row[7] else null
            }
            val blocks = textBlocks(names.joinToString("\n"),Field.DISPLAY.maxBytes)
            if (rows.size + 1 + blocks.size > Field.DISPLAY.maxRows) "truncated" else {
                blocks.forEachIndexed { index, block -> add("socket:$index",block) }
                "complete"
            }
        }
    } catch (_: SecurityException) {
        "restricted"
    } catch (_: IOException) {
        "unavailable"
    } catch (cancelled: java.util.concurrent.CancellationException) {
        throw cancelled
    } catch (_: IllegalStateException) {
        "truncated"
    }
    add("socketState",status)
    return Reading(if (status == "complete" && panel.state == State.COMPLETE) State.COMPLETE else State.PARTIAL,rows)
}
