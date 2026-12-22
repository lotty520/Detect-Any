package com.detectany.collectors.screenshare

import android.content.Context
import android.hardware.input.InputManager
import android.provider.Settings
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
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

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        findings += checkScrcpySockets()
        findings += checkInputDevices()
        // The debugging switch is context only, even while charging in the foreground.
        val adb = isAdbEnabled()
        val installed = findRemoteDesktopApps()
        findings += checkRemoteDesktop(installed)
        findings += checkScreenRecordingState()
        val touch = InputEventMonitor.snapshot()
        findings += touch.findings()
        findings += checkVirtualDisplays(adb)
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "scrcpySockets" to findings.count { it.ruleId.startsWith("screenshare.scrcpy") }.toString(),
                "adbEnabled" to adb.toString(),
                "remoteDesktopApps" to if (remoteDesktopPackages.isEmpty()) "not configured" else installed.size.toString(),
                "screenRecording" to (ScreenRecordingMonitor.stateVisible?.toString() ?: "unknown"),
                "inputEvents" to touch.total.toString(),
                "selfDisplayId" to SelfDisplayTracker.displayId.toString(),
                "virtualDisplays" to findings.count { it.ruleId.startsWith("screenshare.virtual_display") }.toString(),
            ),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    // Use the system recording callback on supported versions.

    private fun checkScreenRecordingState(): List<Finding> {
        // Only a positive callback confirms capture. Null means unknown.
        val visible = ScreenRecordingMonitor.stateVisible ?: return emptyList()
        return if (visible) {
            listOf(
                Finding(
                    ruleId = "screenshare.recording_active",
                    collector = id,
                    confidence = Confidence.B, // This is an explicit platform observation.
                    category = Finding.Category.SCREEN_SHARE,
                    framework = null,
                    detail = "Screen-recording callback confirms this app is being recorded (status-bar recording indicator semantics, API 34+)",
                    raw = mapOf(
                        "stateVisible" to "true",
                        "lastChangedAtMs" to ScreenRecordingMonitor.lastChangedAtMs.toString(),
                    ),
                ),
            )
        } else emptyList()
    }

    // Local socket visibility.

    private fun checkScrcpySockets(): List<Finding> {
        val unix = runCatching { File("/proc/net/unix").readLines() }.getOrDefault(emptyList())
        return if (unix.any { it.contains("scrcpy_", true) }) {
            listOf(
                Finding(
                    ruleId = "screenshare.scrcpy_socket",
                    collector = id,
                    confidence = Confidence.A,
                    category = Finding.Category.SCREEN_SHARE,
                    framework = "scrcpy",
                    detail = "scrcpy abstract socket found (screen mirroring active)",
                    raw = mapOf("socket" to "scrcpy_"),
                ),
            )
        } else emptyList()
    }

    // Inspect physical and virtual input devices.

    private fun checkInputDevices(): List<Finding> = buildList {
        runCatching {
            val im = context.getSystemService(Context.INPUT_SERVICE) as? InputManager ?: return@runCatching
            @Suppress("DEPRECATION")
            val ids = im.inputDeviceIds
            for (devId in ids) {
                val device = im.getInputDevice(devId) ?: continue
                val name = device.name ?: continue
                if (name.contains("scrcpy", true)) {
                    add(
                        Finding(
                            ruleId = "screenshare.scrcpy_hid",
                            collector = id,
                            confidence = Confidence.A,
                            category = Finding.Category.REMOTE_CONTROL,
                            framework = "scrcpy",
                            detail = "scrcpy HID virtual input device found: $name",
                            raw = mapOf("device" to name.hashCode().toString()),
                        ),
                    )
                }
                if (device.isVirtual && !name.contains("virtual", true)) {
                    add(
                        Finding(
                            ruleId = "screenshare.virtual_input",
                            collector = id,
                            confidence = Confidence.B,
                            category = Finding.Category.AUTOMATION,
                            framework = null,
                            detail = "Virtual input device (not physical hardware): $name",
                            raw = mapOf("device" to name.hashCode().toString()),
                        ),
                    )
                }
            }
        }
    }

    // Debugging state.

    private fun isAdbEnabled(): Boolean = runCatching {
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
    }.getOrDefault(false)

    // Remote assistance packages.

    private fun findRemoteDesktopApps(): List<Pair<String, String>> {
        return remoteDesktopPackages.mapNotNull { (pkg, name) ->
            runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
                pkg to name
            }.getOrNull()
        }
    }

    private fun checkRemoteDesktop(installed: List<Pair<String, String>>): List<Finding> = buildList {
        if (installed.isEmpty()) return@buildList

        // Check whether the corresponding service is enabled.
        val enabledServices = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
        }.getOrDefault("")

        for ((pkg, name) in installed) {
            val accessibilityActive = enabledServices.contains(pkg, true)
            add(
                Finding(
                    ruleId = "screenshare.remote_desktop.$name",
                    collector = id,
                    confidence = if (accessibilityActive) Confidence.B else Confidence.C,
                    category = Finding.Category.REMOTE_CONTROL,
                    framework = name,
                    detail = if (accessibilityActive) {
                        "$name is installed with accessibility enabled (remote control indicator)"
                    } else {
                        "$name is installed with accessibility disabled (grade C, possibly legitimate remote support)"
                    },
                    raw = mapOf("pkg" to pkg, "accessibility" to accessibilityActive.toString()),
                ),
            )
        }
    }

    // Virtual displays.

    /**
     * Classify secondary displays separately. Debugging alone is insufficient to establish control.
     */
    private fun checkVirtualDisplays(adb: Boolean): List<Finding> = runCatching {
        val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? android.hardware.display.DisplayManager
            ?: return emptyList()
        val self = SelfDisplayTracker.displayId
        val overlaySetting = Settings.Global.getString(context.contentResolver, "overlay_display_devices")
        val castRoutes = castRouteNames()
        val ctx = VirtualDisplayClassifier.ClassifyContext(overlaySetting, adb, castRoutes)

        val findings = mutableListOf<Finding>()
        for (display in dm.getDisplays()) {
            val dId = display.displayId
            if (dId == android.view.Display.DEFAULT_DISPLAY) continue
            val snapshot = VirtualDisplayClassifier.DisplaySnapshot(
                displayId = dId,
                name = display.name,
                flags = display.flags,
                isSelf = dId == self,
            )
            val c = VirtualDisplayClassifier.classify(snapshot, ctx)
            val evidenceBase = mapOf(
                "displayId" to dId.toString(),
                "name" to (display.name ?: ""),
                "flags" to "0x${snapshot.flags.toString(16)}",
                "class" to c.cls.name,
                "chain" to c.chain.joinToString(" → "),
                "calibrationV" to VirtualDisplayClassifier.CALIBRATION_VERSION.toString(),
                "self" to snapshot.isSelf.toString(),
            )
            when {
                snapshot.isSelf && VirtualDisplayClassifier.compositeShellControl(c.cls, adb) -> findings.add(
                    Finding(
                        ruleId = "screenshare.virtual_display_shell_control",
                        collector = id,
                        confidence = Confidence.B, // Shell ownership and ADB together support a composite finding.
                        category = Finding.Category.SCREEN_SHARE,
                        framework = "scrcpy",
                        detail = "App is running on a virtual display matching scrcpy while USB debugging is enabled.",
                        raw = evidenceBase + ("adb" to "1"),
                    ),
                )
                snapshot.isSelf && c.cls != VirtualDisplayClassifier.DisplayClass.LEGIT_CAST_OEM -> findings.add(
                    Finding(
                        ruleId = "screenshare.virtual_display_posture",
                        collector = id,
                        confidence = Confidence.C, // Keep individual observations weak until verified across vendors.
                        category = Finding.Category.SCREEN_SHARE,
                        framework = if (c.cls == VirtualDisplayClassifier.DisplayClass.SHELL_OWNED) "scrcpy" else null,
                        detail = "App is running on a non-default display (class=${c.cls.name}; ${chainSummary(c)})",
                        raw = evidenceBase + ("adb" to adb.toString()),
                    ),
                )
                else -> findings.add(
                    Finding(
                        ruleId = "screenshare.virtual_display_observed",
                        collector = id,
                        confidence = Confidence.C, // Exclude the display hosting this app where appropriate.
                        category = Finding.Category.SCREEN_SHARE,
                        framework = if (c.cls == VirtualDisplayClassifier.DisplayClass.SHELL_OWNED) "scrcpy" else null,
                        detail = "Non-default display present (class=${c.cls.name}; ${chainSummary(c)})",
                        raw = evidenceBase,
                    ),
                )
            }
        }
        findings
    }.getOrDefault(emptyList())

    private fun chainSummary(c: VirtualDisplayClassifier.Classification): String =
        c.chain.joinToString(" → ")

    /** Use active route names for attribution and remain conservative if unavailable. */
    @Suppress("DEPRECATION")
    private fun castRouteNames(): Set<String> = runCatching {
        val mr = context.getSystemService(Context.MEDIA_ROUTER_SERVICE) as? android.media.MediaRouter
            ?: return emptySet()
        buildSet {
            for (i in 0 until mr.routeCount) {
                runCatching { add(mr.getRouteAt(i).getName(context).toString()) }
            }
        }
    }.getOrDefault(emptySet())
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
