package com.detectany.app

import android.os.Bundle
import android.os.Debug
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.sdk.FullCollectorSdk
import org.junit.Test

/** Serial comparison of the original v1 readers only. Never add an SDK callback to time them. */
class ReaderCostDeviceTest {
    @Test fun costs() {
        org.junit.Assume.assumeTrue(InstrumentationRegistry.getArguments().getString("readerCosts") == "true")
        val inst = InstrumentationRegistry.getInstrumentation()
        val app = inst.targetContext.applicationContext as DetectAnyApp
        fun allocated() = checkNotNull(Debug.getRuntimeStat("art.gc.bytes-allocated")).toLong()
        createOfflineFullSdk(app).use { sdk ->
            @Suppress("UNCHECKED_CAST")
            val sources = FullCollectorSdk::class.java.getDeclaredField("local").apply { isAccessible = true }
                .get(sdk) as Map<Slot, FullCollectorSdk.Reader>
            repeat(4) {
                val rows = sources.map { (slot, reader) ->
                    val start = allocated()
                    val state = try {
                        reader.read()
                        "OK"
                    } catch (e: java.io.IOException) {
                        when (e.javaClass.simpleName) {
                            "MissingPropertyAreas" -> "AREAS"
                            "MissingPropertyList" -> "LIST"
                            else -> "IO"
                        }
                    } catch (_: SecurityException) {
                        "DENIED"
                    }
                    val bytes = allocated() - start
                    "${slot.name}=$state,$bytes"
                }
                inst.sendStatus(0, Bundle().apply { putString("readerCosts", rows.joinToString(" ")) })
            }
        }
    }
}
