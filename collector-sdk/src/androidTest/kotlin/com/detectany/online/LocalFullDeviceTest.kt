package com.detectany.online

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.fixtures.*
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.FullAvailability
import com.detectany.protocol.Wire
import com.detectany.protocol.platformtrial.*
import com.detectany.protocol.runtimetrial.InstrumentSample
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.protocol.v1.ExecutionStatus
import com.detectany.sdk.AndroidFullReaders
import com.google.protobuf.ByteString
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Two fresh rounds with real readers in a test-only APK that has no network permission. */
class LocalFullDeviceTest {
    @Test fun localOnly() {
        val harness = InstrumentationRegistry.getInstrumentation()
        val app = harness.targetContext
        assertEquals(35, app.applicationInfo.targetSdkVersion)
        assertEquals(PackageManager.PERMISSION_DENIED, app.checkSelfPermission(Manifest.permission.INTERNET))
        val db = JSONObject(harness.context.assets.open("bundled.json").bufferedReader().use { it.readText() })
        assertEquals(26, db.getInt("version"))
        fun rows(name: String) = db.getJSONArray(name).let { a -> List(a.length()) { a.getJSONObject(it) } }
        val paths = rows("paths").map { it.getString("path") }.toMutableList()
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
        val trace = LocalCoverage()
        androidFull(app, paths, sockets, properties, targets, behavior, publicInstrumentTable(),
            publicVirtualTable(), screen, trace).use { reader ->
            var previous: ByteString? = null
            repeat(2) { index ->
                val start = System.nanoTime()
                val bytes = reader.collect(start, 2_500_000_000L)
                val us = (System.nanoTime() - start) / 1000
                val decoded = CollectionDecoder.onlineFull(bytes)
                assertTrue(previous != decoded.envelope.scanId)
                previous = decoded.envelope.scanId
                assertEquals(AndroidOnlineV2.ITEMS.map { it.itemId }, decoded.envelope.blocksList.map { it.itemId })
                assertFalse(decoded.samples.containsKey(5))
                val propertiesSample = decoded.samples[3] as FullProperties
                assertEquals(2, propertiesSample.version)
                assertTrue(propertiesSample.hasAreasAvailable())
                assertEquals(5, propertiesSample.predicatesCount)
                assertEquals(6, propertiesSample.pairsCount)
                if (!propertiesSample.areasAvailable) {
                    assertEquals(0, propertiesSample.areasCount)
                    assertEquals(ExecutionStatus.PARTIAL, FullAvailability.of(propertiesSample).status)
                }
                assertTrue(decoded.envelope.blocksList.none { it.status == ExecutionStatus.NOT_CONFIGURED })
                for (block in decoded.envelope.blocksList.filter { it.hasPayload() }) {
                    val body = Wire.boundSample(block.payload.toByteArray())
                    assertTrue(body.scanId == previous)
                    assertEquals(0, body.domainsCount)
                    if (block.itemId != 2) assertEquals(0, body.groupsCount + body.sharedCount)
                }
                assertTrue((decoded.samples[9] as InstrumentSample).transport == Transport.TRANSPORT_NONE)
                val posture = decoded.samples[11] as PostureSample
                assertTrue(posture.settingsUnavailable && posture.servicesCount == 0)
                val display = decoded.samples[12] as ScreenSample
                assertTrue(display.apps == Apps.APPS_UNAVAILABLE && display.servicesCount == 0)
                val counts = decoded.samples.values.map { FullAvailability.of(it).status }
                val complete = counts.count { it == ExecutionStatus.OK }
                val partial = counts.count { it == ExecutionStatus.PARTIAL }
                assertTrue(complete + partial > 0)
                assertTrue(partial > 0)
                val missing = decoded.envelope.blocksCount - complete - partial
                val details = trace.lines(index + 1, decoded)
                harness.sendStatus(2, Bundle().apply {
                    putString("stream", details.joinToString("\n", postfix = "\n"))
                })
                harness.sendStatus(2, Bundle().apply {
                    putString("stream", "L2 round=${index+1} complete=$complete partial=$partial missing=$missing " +
                        "payloads=${counts.size} bytes=${bytes.size} localUs=$us\n")
                })
            }
        }
    }
}
