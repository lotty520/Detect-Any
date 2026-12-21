package com.detectany.collectors.screenshare

import android.content.Context
import android.hardware.input.InputManager
import android.os.BatteryManager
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
) : Collector {

    override val id: CollectorId = CollectorId.C12_SCREEN_SHARE

    /** Known remote desktop packages. */
    private val remoteDesktopPackages = mapOf(
        "com.anydesk.anydeskandroid" to "anydesk",
        "com.teamviewer.quicksupport.market" to "teamviewer",
        "com.teamviewer.host.market" to "teamviewer",
        "com.teamviewer.teamviewer.market.mobile" to "teamviewer",
        "com.sand.airdroid" to "airdroid",
        "com.sand.airmirror" to "airmirror",
        "com.koushikdutta.vysor" to "vysor",
        "com.google.chromeremotedesktop" to "chromeremote",
    )

    /** Allow known display filters and assistive overlays. */
    private val overlayWhitelist = setOf(
        "com.urbandroid.lux", // Twilight
        "com.justgetflux.flux", // f.lux
        "net.dinglisch.android.taskerm", // Tasker (overlay)
    )

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        findings += checkScrcpySockets()
        findings += checkInputDevices()
        findings += checkAdbSession()
        findings += checkRemoteDesktop()
        findings += checkOverlay()
        findings += checkScreenRecordingState()
        findings += checkInputBehavior()
        findings += checkVirtualDisplays()
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "scrcpySockets" to findings.count { it.ruleId.startsWith("screenshare.scrcpy") }.toString(),
                "adbEnabled" to isAdbEnabled().toString(),
                "remoteDesktopApps" to findRemoteDesktopApps().size.toString(),
                "screenRecording" to (ScreenRecordingMonitor.stateVisible?.toString() ?: "unknown"),
                "inputEvents" to InputEventMonitor.snapshot().total.toString(),
                "selfDisplayId" to SelfDisplayTracker.displayId.toString(),
                "virtualDisplays" to findings.count { it.ruleId.startsWith("screenshare.virtual_display") }.toString(),
            ),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    // Input observations require enough samples to interpret.

    private fun checkInputBehavior(): List<Finding> {
        val snap = InputEventMonitor.snapshot()
        if (snap.total < 30) return emptyList() // A cold start may have only metadata.
        val findings = mutableListOf<Finding>()
        if (snap.accessibilityRatio > 0.3f) {
            findings.add(
                Finding(
                    ruleId = "input.accessibility_ratio",
                    collector = id,
                    confidence = Confidence.C, // Allow legitimate accessibility input.
                    category = Finding.Category.AUTOMATION,
                    framework = null,
                    detail = "Input events: ${(snap.accessibilityRatio * 100).toInt()}% accessibility-injected over last ${snap.total} events (auto-clicker / remote-control signature; also legitimate for accessibility users)",
                    raw = mapOf("ratio" to snap.accessibilityRatio.toString(), "total" to snap.total.toString()),
                ),
            )
        }
        if (snap.syntheticRatio > 0.5f || snap.virtualRatio > 0.5f) {
            findings.add(
                Finding(
                    ruleId = "input.synthetic_ratio",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.AUTOMATION,
                    framework = null,
                    detail = "Input events: synthetic/virtual-device source ${(maxOf(snap.syntheticRatio, snap.virtualRatio) * 100).toInt()}% (Instrumentation/adb injection or virtual HID)",
                    raw = mapOf("synthetic" to snap.syntheticRatio.toString(), "virtual" to snap.virtualRatio.toString()),
                ),
            )
        }
        return findings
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

    private fun isUsbPlugged(): Boolean = runCatching {
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager ?: return false
        bm.isCharging && bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_STATUS) == BatteryManager.BATTERY_STATUS_CHARGING
    }.getOrDefault(false)

    private fun isAppInForeground(): Boolean = runCatching {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
        val pid = android.os.Process.myPid()
        am?.runningAppProcesses?.firstOrNull { it.pid == pid }?.importance ==
            android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
    }.getOrDefault(false)

    private fun checkAdbSession(): List<Finding> = buildList {
        val adb = isAdbEnabled()
        if (!adb) return@buildList

        val usb = isUsbPlugged()
        val fg = isAppInForeground()

        // ADB availability alone cannot establish an active remote session.
        if (adb && usb && fg) {
            add(
                Finding(
                    ruleId = "screenshare.adb_session",
                    collector = id,
                    confidence = Confidence.C, // Treat device state as weak evidence.
                    category = Finding.Category.REMOTE_CONTROL,
                    framework = null,
                    detail = "Debug surface open: ADB + USB + foreground (possible scrcpy session; direct verdict comes from socket/HID A-grade probes)",
                    raw = mapOf("adb" to "1", "usb" to "1", "foreground" to "1"),
                ),
            )
        } else {
            add(
                Finding(
                    ruleId = "screenshare.adb_enabled",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.REMOTE_CONTROL,
                    framework = null,
                    detail = "ADB debugging enabled (device posture factor, not a remote-control verdict basis)",
                    raw = mapOf("adb" to "1", "usb" to usb.toString()),
                ),
            )
        }
    }

    // Remote assistance packages.

    private fun findRemoteDesktopApps(): List<Pair<String, String>> {
        return remoteDesktopPackages.mapNotNull { (pkg, name) ->
            runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
                pkg to name
            }.getOrNull()
        }
    }

    private fun checkRemoteDesktop(): List<Finding> = buildList {
        val installed = findRemoteDesktopApps()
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
    private fun checkVirtualDisplays(): List<Finding> = runCatching {
        val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? android.hardware.display.DisplayManager
            ?: return emptyList()
        val self = SelfDisplayTracker.displayId
        val overlaySetting = Settings.Global.getString(context.contentResolver, "overlay_display_devices")
        val castRoutes = castRouteNames()
        val adb = isAdbEnabled()
        val ctx = VirtualDisplayClassifier.ClassifyContext(overlaySetting, adb, castRoutes)

        val findings = mutableListOf<Finding>()
        var selfClass: VirtualDisplayClassifier.DisplayClass? = null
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
            if (snapshot.isSelf) selfClass = c.cls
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
                snapshot.isSelf && c.cls == VirtualDisplayClassifier.DisplayClass.SHELL_OWNED && adb -> findings.add(
                    Finding(
                        ruleId = "screenshare.virtual_display_shell_control",
                        collector = id,
                        confidence = Confidence.B, // Shell ownership and ADB together support a composite finding.
                        category = Finding.Category.SCREEN_SHARE,
                        framework = "scrcpy",
                        detail = "App is running on a shell-created virtual display with ADB posture present (scrcpy --new-display class remote control; physical screen shows nothing)",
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

    // Overlay permissions.

    private fun checkOverlay(): List<Finding> = buildList {
        val canDraw = Settings.canDrawOverlays(context)
        if (!canDraw) return@buildList

        // Exclude trusted overlay providers.
        val selfPkg = context.packageName
        val isWhitelisted = overlayWhitelist.any { selfPkg.startsWith(it) }

        if (!isWhitelisted) {
            add(
                Finding(
                    ruleId = "screenshare.overlay_permission",
                    collector = id,
                    confidence = Confidence.C, // Display filters and floating controls can be legitimate.
                    category = Finding.Category.OVERLAY_INJECTION,
                    framework = null,
                    detail = "An app holds overlay permission (possibly GameGuardian/Mod Menu, possibly a legitimate filter)",
                    raw = mapOf("canDrawOverlays" to "true"),
                ),
            )
        }
    }
}
