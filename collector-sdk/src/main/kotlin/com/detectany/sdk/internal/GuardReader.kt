package com.detectany.sdk.internal

import android.content.Context
import android.content.pm.PackageManager
import com.detectany.core.nativeplatform.GuardJni
import com.detectany.core.nativeplatform.views.GuardViews
import com.detectany.protocol.platformtrial.Baseline
import com.detectany.protocol.platformtrial.GuardSample
import com.detectany.sdk.FullCollectorSdk
import java.io.IOException
import java.nio.ByteBuffer
import java.security.NoSuchAlgorithmException

/** Local base-APK comparisons only. The host cannot supply a reference through the grant. */
internal class GuardReader(
    private val reference: () -> ByteArray?,
    private val signer: () -> ByteArray,
    private val dex: () -> Long,
    private val trace: () -> Long,
    private val equal: (ByteArray, ByteArray) -> Boolean,
) : FullCollectorSdk.Reader {
    constructor(app: Context) : this(
        { GuardViews.baseline(app) }, { GuardViews.computeSignatureDigest(app) },
        { GuardViews.computeDexCrc(app) }, GuardViews::readTracerPid,
        { actual, expected -> GuardJni.constantTimeEquals(actual, expected) },
    )

    override fun read(): FullCollectorSdk.Snapshot {
        val traced = observe { trace().takeIf { it >= 0 }?.let { it > 0 } }
        // Missing and unreadable assets have distinct wire states. Neither triggers calibration.
        var missing = Baseline.BASELINE_UNAVAILABLE
        val baseline = observe {
            val bytes = reference()
            if (bytes == null) missing = Baseline.BASELINE_NOT_CONFIGURED
            bytes?.takeIf { it.size == 36 }
        }
        fun compare(start: Int, end: Int, actual: () -> ByteArray): Baseline {
            if (baseline == null) return missing
            val same = observe {
                val value = actual()
                if (value.size != end - start) null else equal(value, baseline.copyOfRange(start, end))
            }
            return when (same) {
                true -> Baseline.BASELINE_EQUAL
                false -> Baseline.BASELINE_DIFFERENT
                null -> Baseline.BASELINE_UNAVAILABLE
            }
        }
        val bytes = GuardSample.newBuilder().setVersion(1)
            .setSignature(compare(0, 32, signer))
            .setDex(compare(32, 36) {
                val crc = dex()
                require(crc in 0..0xffffffffL)
                ByteBuffer.allocate(4).putInt(crc.toInt()).array()
            })
            .setTraced(reading(traced)).build().toByteArray()
        check(bytes.size <= 512)
        return FullCollectorSdk.Snapshot(bytes)
    }

    // Do not convert cancellation into a valid observation.
    private inline fun <T> observe(read: () -> T): T? {
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        return try {
            read()
        } catch (_: IOException) {
            null
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: NoSuchAlgorithmException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (cancelled: java.util.concurrent.CancellationException) {
            throw cancelled
        } catch (_: IllegalStateException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: UnsatisfiedLinkError) {
            null
        }
    }
}
