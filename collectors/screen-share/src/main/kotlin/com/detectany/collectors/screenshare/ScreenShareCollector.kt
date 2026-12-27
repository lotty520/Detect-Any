package com.detectany.collectors.screenshare

import android.content.Context
import android.hardware.input.InputManager
import android.provider.Settings
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ObservedRound
import com.detectany.core.model.ScanInput
import java.io.File

/**
 * C12 combines screen capture, remote assistance, input and display observations.
 */
class ScreenShareCollector(
    private val context: Context,
    private val remoteDesktopPackages: Map<String, String> = emptyMap(),
) : Collector {

    override val id: CollectorId = CollectorId.C12_SCREEN_SHARE

    override fun collect(input: ScanInput): CollectorResult = collectRound(input, null)

    fun observeOnce() = ObservedRound(this) { input ->
        val facts = ScreenObservation()
        val result = collectRound(input, facts)
        result to facts.takeIf { it["screen.recording"] != null }
    }

    private fun collectRound(input: ScanInput, facts: ScreenObservation?): CollectorResult {
        val signals = ScreenSignals(facts)
        return try {
            signals.recording(ScreenRecordingMonitor.snapshot(input.apiLevel))
            signals.channel("debug") { DebugEnvironmentProbe.read(context).toMeta() to emptyList() }
            signals.channel("touch") {
                val touch = InputEventMonitor.snapshot()
                facts?.touch(touch)
                mapOf("inputEvents" to touch.total.toString()) to touch.findings()
            }
            signals.channel("display") { SelfDisplayTracker.sample(context.applicationContext) }
            signals.channel("input") {
                val manager = context.getSystemService(InputManager::class.java) ?: error("input")
                PointerObservation.sample(manager) to emptyList()
            }
            signals.endpoints {
                ScreenEndpoints.read(input.apiLevel, input.targetSdk) { File("/proc/net/unix").inputStream() }
            }
            signals.channel("apps") {
                val matches = remoteApps(remoteDesktopPackages, { pkg ->
                    @Suppress("DEPRECATION")
                    context.packageManager.getPackageInfo(pkg, 0)
                    true
                }, { Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) }, facts)
                val status = if (remoteDesktopPackages.isEmpty()) Access.NOT_CONFIGURED.name else matches.size.toString()
                mapOf("screen.apps" to status) to matches
            }
            // Optional SDK history never contributes a finding or turns a blocked scan into success.
            signals.result(DisplayEventMonitor.snapshot())
        } catch (_: Throwable) {
            CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED)
        }
    }
}

internal fun InputEventMonitor.Snapshot.findings(): List<Finding> = buildList {
    if (directEvents + partialEvents > 0) {
        add(
            Finding(
                ruleId = "overlay.touch_obscured",
                collector = CollectorId.C12_SCREEN_SHARE,
                confidence = Confidence.C,
                category = Finding.Category.OVERLAY_INJECTION,
                framework = null,
                detail = "Of $gestures sampled gestures, $directGestures were obscured at the touch point " +
                    "($directDurationMs ms observed) and $partialGestures elsewhere ($partialDurationMs ms observed). " +
                    "A gesture can appear in both counts. The covering app is unknown.",
                raw = mapOf(
                    "directEvents" to directEvents.toString(),
                    "partialEvents" to partialEvents.toString(),
                    "gestures" to gestures.toString(),
                    "directGestures" to directGestures.toString(),
                    "partialGestures" to partialGestures.toString(),
                    "directDurationMs" to directDurationMs.toString(),
                    "partialDurationMs" to partialDurationMs.toString(),
                    "total" to total.toString(),
                ),
            ),
        )
    }
    if (total < 30) return@buildList
    if (accessibilityRatio > 0.3f) {
        add(
            Finding(
                ruleId = "input.accessibility_ratio",
                collector = CollectorId.C12_SCREEN_SHARE,
                confidence = Confidence.C, // Allow legitimate accessibility input.
                category = Finding.Category.AUTOMATION,
                framework = null,
                detail = "Input events: ${(accessibilityRatio * 100).toInt()}% marked as generated or modified by accessibility services over last ${total} events",
                raw = mapOf("ratio" to accessibilityRatio.toString(), "total" to total.toString()),
            ),
        )
    }
    if (syntheticRatio > 0.5f || virtualRatio > 0.5f) {
        add(
            Finding(
                ruleId = "input.synthetic_ratio",
                collector = CollectorId.C12_SCREEN_SHARE,
                confidence = Confidence.C,
                category = Finding.Category.AUTOMATION,
                framework = null,
                detail = "Input events: synthetic/virtual-device source ${(maxOf(syntheticRatio, virtualRatio) * 100).toInt()}% (Instrumentation/adb injection or virtual HID)",
                raw = mapOf("synthetic" to syntheticRatio.toString(), "virtual" to virtualRatio.toString()),
            ),
        )
    }
}
