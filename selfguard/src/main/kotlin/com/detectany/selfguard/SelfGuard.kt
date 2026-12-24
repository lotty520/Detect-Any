package com.detectany.selfguard

import android.content.Context
import android.content.pm.PackageManager
import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import java.security.MessageDigest
import java.util.zip.ZipFile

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

    data class Inspection(val findings: List<Finding>, val traceReadable: Boolean)

    fun inspect(): List<Finding> = inspectWithStatus().findings

    /** Every result belongs to this call, including failures. Never retain process IDs. */
    fun inspectWithStatus(): Inspection {
        val trace = try {
            tracerPid()
        } catch (_: Exception) {
            -1L
        }
        return Inspection(findings(trace > 0), trace >= 0)
    }

    private fun findings(traced: Boolean): List<Finding> = buildList {
        // Compare the signing identity with the trusted baseline.
        if (expectedSignature != null) {
            val actualSig = signatureSha256()
            if (actualSig != null && !bytesEqual(actualSig, expectedSignature)) {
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
        }

        if (expectedDexCrc != null) {
            val actualCrc = dexCrc()
            if (actualCrc != null && !bytesEqual(crcBytes(actualCrc), crcBytes(expectedDexCrc))) {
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
                context.assets.open("guard-v1.bin").use { GuardJni.decodeBaseline(it.readBytes()) }
            } catch (_: java.io.IOException) {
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

        @Suppress("DEPRECATION")
        fun computeSignatureDigest(context: Context): ByteArray {
            val pm = context.packageManager
            val signatures = if (android.os.Build.VERSION.SDK_INT >= 28) {
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                    .signingInfo?.apkContentsSigners
            } else {
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
            }
            val cert = signatures?.singleOrNull() ?: error("expected one current signer")
            return MessageDigest.getInstance("SHA-256").digest(cert.toByteArray())
        }

        fun computeDexCrc(context: Context): Long {
            val apk = context.applicationInfo.sourceDir ?: error("no sourceDir")
            ZipFile(apk).use { zip ->
                val pattern = Regex("classes[0-9]*[.]dex")
                return aggregateDexCrc(zip.entries().asSequence()
                    .filter { pattern.matches(it.name) }.map { it.crc }.toList())
            }
        }

        // Same ordering and little-endian encoding as guardDexCrc in app/build.gradle.kts.
        internal fun aggregateDexCrc(values: List<Long>): Long {
            require(values.isNotEmpty() && values.all { it in 0..0xffffffffL })
            val digest = java.util.zip.CRC32()
            for (value in values.sorted()) {
                for (shift in 0..24 step 8) digest.update((value ushr shift).toInt())
            }
            return digest.value
        }

        fun readTracerPid(): Long {
            val status = runCatching { java.io.File("/proc/self/status").readText() }.getOrNull() ?: return -1
            return status.lineSequence()
                .firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(':')?.trim()?.toLongOrNull() ?: -1
        }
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
