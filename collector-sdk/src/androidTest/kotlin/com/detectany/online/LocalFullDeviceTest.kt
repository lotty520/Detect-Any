package com.detectany.online

import android.Manifest
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Debug
import com.detectany.core.nativeplatform.views.AppViews
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.FullAvailability
import com.detectany.protocol.Wire
import com.detectany.protocol.platformtrial.*
import com.detectany.protocol.runtimetrial.InstrumentSample
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.protocol.v1.ExecutionStatus
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test

/** Two fresh rounds with real readers in a test-only APK that has no network permission. */
class LocalFullDeviceTest {
    // ART records the executed methods across collector threads. Keep the trace in private
    // cache, inspect only method names and discard it before reporting any result.
    private fun methods(block: () -> Unit): Set<String> {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val file = java.io.File.createTempFile("audit", ".trace", cache)
        try {
            Debug.startMethodTracing(file.absolutePath, 32 * 1024 * 1024)
            try { block() } finally { Debug.stopMethodTracing() }
            val lines = file.bufferedReader().useLines { lines -> lines.takeWhile { it != "*end" }.toList() }
            check("data-file-overflow=false" in lines && "*methods" in lines) { "Incomplete method audit" }
            return lines.dropWhile { it != "*methods" }.drop(1).map { line ->
                val fields = line.split('\t')
                fields[1].replace('/', '.').removePrefix("L").removeSuffix(";") + "." + fields[2]
            }.toSet()
        } finally {
            check(file.delete())
        }
    }

    @Test fun localOnly() {
        val harness = InstrumentationRegistry.getInstrumentation()
        val app = harness.targetContext
        assertEquals(35, app.applicationInfo.targetSdkVersion)
        assertEquals(PackageManager.PERMISSION_DENIED, app.checkSelfPermission(Manifest.permission.INTERNET))
        if (InstrumentationRegistry.getArguments().getString("c5Audit") == "true") {
            val forbidden = setOf("com.detectany.core.nativeplatform.views.AppViews.query",
                "com.detectany.core.nativeplatform.views.AppViews.scan")
            // Positive control uses only our own APK. All C5 signing requests go through query.
            val control = methods {
                checkNotNull(AppViews.query(app.packageManager, app.packageName, true))
                AppViews.scan(app.applicationInfo.sourceDir, emptyList())
            }
            check(control.containsAll(forbidden)) { "C5 control not observed" }
            val online = methods {
                publicFullReader(app, LocalCoverage()).use { reader ->
                    val frame = reader.collect(System.nanoTime(), 15_000_000_000L)
                    check(CollectionDecoder.onlineFull(frame).envelope.blocksCount == 12)
                }
            }
            check(online.any { it.startsWith("com.detectany.sdk.AndroidFullReaders.onlineSources") })
            check(online.none { it in forbidden || it.startsWith("com.detectany.sdk.internal.AppReader.") })
            harness.sendStatus(2, Bundle().apply { putString("stream", "C5 query=0 signing=0 content=0\n") })
        }
        val trace = LocalCoverage()
        publicFullReader(app, trace).use { reader ->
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
