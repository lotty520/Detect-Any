package com.detectany.selfguard

import android.content.Context
import com.detectany.core.nativeplatform.views.GuardViews
import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import java.io.IOException

/**
 * Check application integrity and debugger state independently of UI rendering.
 */
class SelfGuardService(
    private val signatureSha256: () -> ByteArray?,
    private val dexCrc: () -> Long?,
    private val tracerPid: () -> Long = { readTracerPid() },
    private val expectedSignature: ByteArray?,
    private val expectedDexCrc: Long?,
    /** Use native comparison in production and an injected implementation in host tests. */
    private val bytesEqual: (ByteArray, ByteArray) -> Boolean = { a, b -> GuardJni.constantTimeEquals(a, b) },
) {
    val integrityConfigured: Boolean get() = expectedSignature != null && expectedDexCrc != null

    enum class Baseline { NOT_CONFIGURED, UNAVAILABLE, EQUAL, DIFFERENT }
    data class Inspection(
        val findings: List<Finding>,
        val traceReadable: Boolean,
        val signature: Baseline,
        val dex: Baseline,
        val traced: Boolean,
    )

    fun inspect(): List<Finding> = inspectWithStatus().findings

    /** Every result belongs to this call, including failures. Never retain process IDs. */
    fun inspectWithStatus(): Inspection {
        val trace = try {
            tracerPid()
        } catch (_: Exception) {
            -1L
        }
        fun compare(expected: ByteArray?, read: () -> ByteArray?): Baseline {
            if (expected == null) return Baseline.NOT_CONFIGURED
            val actual = read() ?: return Baseline.UNAVAILABLE
            return if (bytesEqual(actual, expected)) Baseline.EQUAL else Baseline.DIFFERENT
        }
        val signature = compare(expectedSignature, signatureSha256)
        val dex = compare(expectedDexCrc?.let(::crcBytes)) { dexCrc()?.let(::crcBytes) }
        return Inspection(findings(signature, dex, trace > 0), trace >= 0, signature, dex, trace > 0)
    }

    private fun findings(signature: Baseline, dex: Baseline, traced: Boolean): List<Finding> = buildList {
        if (signature == Baseline.DIFFERENT) {
            add(
                Finding(
                    ruleId = "selfguard.repackaged_signature",
                    collector = CollectorId.C7_CODE_INTEGRITY,
                    confidence = Confidence.A,
                    category = Finding.Category.REPACKAGED,
                    framework = null,
                    detail = "APK signature digest mismatch (repackaged)",
                    raw = emptyMap(),
                ),
            )
        }

        if (dex == Baseline.DIFFERENT) {
            add(
                Finding(
                    ruleId = "selfguard.dex_crc",
                    collector = CollectorId.C7_CODE_INTEGRITY,
                    confidence = Confidence.B,
                    category = Finding.Category.REPACKAGED,
                    framework = null,
                    detail = "DEX aggregate CRC32 mismatch (code tampering/injection)",
                    raw = emptyMap(),
                ),
            )
        }

        if (traced) {
            add(
                Finding(
                    ruleId = "selfguard.tracer_pid",
                    collector = CollectorId.C7_CODE_INTEGRITY,
                    confidence = Confidence.B,
                    category = Finding.Category.HOOK,
                    framework = null,
                    detail = "A tracer was visible to this process at sampling time.",
                ),
            )
        }
    }

    companion object {
        private fun crcBytes(value: Long) = java.nio.ByteBuffer.allocate(4).putInt(value.toInt()).array()

        fun fromContext(context: Context): SelfGuardService {
            val baseline = try {
                GuardViews.baseline(context)
            } catch (_: SecurityException) {
                null
            } catch (_: IOException) {
                null
            }
            if (baseline == null) android.util.Log.w("SelfGuard", "Build baseline unavailable")
            return SelfGuardService(
                signatureSha256 = { runCatching { computeSignatureDigest(context) }.getOrNull() },
                dexCrc = { runCatching { computeDexCrc(context) }.getOrNull() },
                expectedSignature = baseline?.copyOfRange(0, 32),
                expectedDexCrc = baseline?.let { java.nio.ByteBuffer.wrap(it).getInt(32).toLong() and 0xffffffffL },
            )
        }

        fun computeSignatureDigest(context: Context) = GuardViews.computeSignatureDigest(context)
        fun computeDexCrc(context: Context) = GuardViews.computeDexCrc(context)
        internal fun isDexEntry(name: String) = GuardViews.isDexEntry(name)
        internal fun aggregateDexCrc(values: List<Long>) = GuardViews.aggregateDexCrc(values)
        fun readTracerPid() = GuardViews.readTracerPid()
    }
}

/**
 * Schedule any configured response outside the scan path.
 */
class SilentResponsePolicy(
    private val delayMs: Long = 5_000,
    private val onDetected: suspend (List<Finding>) -> Unit,
) {
    suspend fun handle(findings: List<Finding>) {
        // A response failure must not crash the host app.
        runCatching {
            if (findings.isNotEmpty()) {
                kotlinx.coroutines.delay(delayMs)
                onDetected(findings)
            }
        }
    }
}
