package com.detectany.online

import android.content.Context
import com.detectany.fixtures.*
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.sdk.AndroidFullReaders
import org.json.JSONObject

/** Bind only the pinned public inputs for the two isolated Android test hosts. */
internal fun publicFullReader(app: Context, trace: LocalCoverage? = null): FullRead {
    val db = JSONObject(app.assets.open("bundled.json").bufferedReader().use { it.readText() })
    require(db.getInt("version") == 26)
    fun rows(name: String) = db.getJSONArray(name).let { a -> List(a.length()) { a.getJSONObject(it) } }
    val paths = rows("paths").map { it.getString("path") }
    val sockets = rows("sockets").map { it.getString("name") }
    val properties = rows("properties").map {
        AndroidFullReaders.Predicate(it.getString("keyPrefix"), if (it.has("valueContains")) it.getString("valueContains") else null)
    }
    val targets = publicReaderTable(db.getJSONObject("mountPair").getString("source"),
        rows("paths").single { it.getString("id") == "path.debug_ramdisk.magisk" }.getString("framework"),
        rows("filesystems").single().getString("fsName"), rows("deviceBaselines").associate { row ->
            val devices = row.getJSONObject("stDev")
            row.getString("model") to listOf("/dev", "/proc", "/sys").map { devices.getLong(it) }
        })
    val inputs = rows("supercalls")
    require(inputs.size == 3)
    fun input(family: String) = inputs.single { it.getString("family") == family }
    fun JSONObject.number(field: String) = getString(field).toLong(16)
    val first = input("ksu_reboot")
    val second = input("apatch_supercall")
    val behavior = publicBehaviorTable(first.number("magic1Hex"), first.number("magic2Hex"),
        second.number("helloCmdHex"), second.number("helloMagicHex"),
        input("ksu_prctl").number("magic1Hex"), second.getString("superkey"))
    val screen = publicScreenSession(AndroidOnlineV2.VERSION.configVersion)
    return androidFull(app, paths, sockets, properties, targets, behavior, publicInstrumentTable(),
        publicVirtualTable(), screen, trace)
}
