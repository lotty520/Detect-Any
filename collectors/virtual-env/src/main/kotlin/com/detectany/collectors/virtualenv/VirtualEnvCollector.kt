package com.detectany.collectors.virtualenv

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.SensorManager
import com.detectany.core.nativeplatform.views.HardwareViews
import com.detectany.core.nativeplatform.views.HardwareViews.sysprop
import android.os.Build
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ObservedRound
import com.detectany.core.model.ScanInput
import java.io.File

/**
 * C10 combines build, hardware, sensor and profile observations. Work profiles are legitimate.
 */
class VirtualEnvCollector(
    private val context: Context,
) : Collector {

    override val id: CollectorId = CollectorId.C10_VIRTUAL_ENV

    override fun collect(input: ScanInput): CollectorResult = collectRound(input, null)

    fun observeOnce() = ObservedRound(this) { input ->
        val facts = VirtualObservation()
        val result = collectRound(input, facts)
        result to facts.takeUnless { result.status == CollectorResult.Status.BLOCKED }
    }

    private fun collectRound(input: ScanInput, facts: VirtualObservation?): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        findings += checkBuildProperties(facts)
        findings += checkHardwareArtifacts(facts)
        findings += checkCpuArchitecture(facts)
        findings += checkSensors(facts)
        val user = UserEnvironmentProbe.read(context)
        facts?.apply {
            userType = user.type
            basis = user.basis
            visible = user.visibleUsers
        }
        findings += UserEnvironmentProbe.findings(user)
        val container = ContainerInputs.capture(context)
        val baseline = container.baseline(facts)
        findings += baseline
        findings += checkGlRenderer(facts)
        val diagnostics = Reading.read { ContainerDiagnostics.collect(context, container, baseline) }.value.orEmpty()
        val identity = Reading.read { ContainerDiagnostics.runtime(context, input.tier) }.value.orEmpty()
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "fingerprint" to Build.FINGERPRINT.takeLast(30),
                "cpuAbi" to (Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"),
            ) + user.toMeta() + diagnostics + identity,
        )
    } catch (_: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to "C10 unavailable"))
    }

    // Build properties.

    private fun checkBuildProperties(facts: VirtualObservation?): List<Finding> = buildList {
        EmulatorMatching.buildPatternHits(Build.FINGERPRINT, Build.MODEL, Build.PRODUCT, Build.HARDWARE).forEach { pattern ->
            facts?.apply { builds = builds or (1 shl EmulatorMatching.BUILD_PATTERNS.indexOf(pattern)) }
            add(
                Finding(
                    ruleId = "emulator.build.$pattern",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.EMULATOR,
                    framework = pattern,
                    detail = "Build property matches emulator pattern: $pattern",
                    raw = mapOf("pattern" to pattern),
                ),
            )
        }

        // Explicit emulator property.
        if (sysprop("ro.kernel.qemu") == "1") {
            facts?.qemu = true
            add(
                Finding(
                    ruleId = "emulator.qemu",
                    collector = id,
                    confidence = Confidence.A,
                    category = Finding.Category.EMULATOR,
                    framework = "qemu",
                    detail = "ro.kernel.qemu=1 (non-spoofable emulator flag)",
                    raw = mapOf("qemu" to "1"),
                ),
            )
        }

        // Keep ambiguous Cuttlefish build hints weak.
        if (EmulatorMatching.cuttlefishHit(Build.PRODUCT, Build.DEVICE)) {
            facts?.cuttlefish = true
            add(
                Finding(
                    ruleId = "emulator.cuttlefish",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.EMULATOR,
                    framework = "cuttlefish",
                    detail = "Cuttlefish device form (cutf/cvd product/device shape) — crosvm virtual device, qemu-family vectors blind to it",
                    raw = mapOf("product" to Build.PRODUCT, "device" to Build.DEVICE),
                ),
            )
        }

        // Virtual device name supplied by the host.
        val avdName = sysprop("ro.boot.qemu.avd_name") ?: sysprop("ro.kernel.qemu.avd_name")
        if (avdName != null) {
            facts?.avd = true
            add(
                Finding(
                    ruleId = "emulator.avd_name",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.EMULATOR,
                    framework = "avd",
                    detail = "AVD name property present (host-injected ro.boot.qemu.avd_name; never set on physical devices)",
                    raw = mapOf("avdNameHash" to avdName.hashCode().toString()),
                ),
            )
        }
    }

    /** Read the JVM property view first, then use the platform reader. */
    // Hardware observations.

    private fun checkHardwareArtifacts(facts: VirtualObservation?): List<Finding> = buildList {
        val paths = listOf(
            "/dev/qemu_pipe" to "qemu",
            "/dev/goldfish_pipe" to "qemu", // Kernel generations expose different pipe names.
            "/dev/socket/qemud" to "qemu",
            "/dev/vboxguest" to "vbox",
            "/proc/irq/9/vboxguest" to "vbox",
            "/data/bluestacks.prop" to "bluestacks",
            "/xbin/bstk" to "bluestacks",
        )
        for (index in paths.indices) {
            val (path, name) = paths[index]
            if (File(path).exists()) {
                facts?.apply { hardware = hardware or (1 shl index) }
                add(
                    Finding(
                        ruleId = "emulator.hw.$name",
                        collector = id,
                        confidence = Confidence.A, // Check device nodes independently of build strings.
                        category = Finding.Category.EMULATOR,
                        framework = name,
                        detail = "Emulator hardware artifact: $path",
                        raw = mapOf("path" to path),
                    ),
                )
            }
        }
    }

    // Compare reported and observed CPU architectures.

    private fun checkCpuArchitecture(facts: VirtualObservation?): List<Finding> {
        val declaredAbi = Build.SUPPORTED_ABIS.firstOrNull() ?: return emptyList()
        val cpuInfo = runCatching { File("/proc/cpuinfo").readText() }.getOrDefault("")

        val isX86 = cpuInfo.contains("x86", true) || cpuInfo.contains("Intel", true) || cpuInfo.contains("AMD", true)
        facts?.arm = declaredAbi.startsWith("arm")
        facts?.x86 = isX86

        return if (isX86 && declaredAbi.startsWith("arm")) {
            // Look for incompatible ARM and x86 observations.
            listOf(
                Finding(
                    ruleId = "emulator.cpu_mismatch",
                    collector = id,
                    confidence = Confidence.A,
                    category = Finding.Category.EMULATOR,
                    framework = null,
                    detail = "CPU ABI mismatch: Build.CPU_ABI=$declaredAbi but /proc/cpuinfo shows x86",
                    raw = mapOf("declaredAbi" to declaredAbi, "cpuX86" to "true"),
                ),
            )
        } else if (isX86 && declaredAbi.startsWith("x86")) {
            // Legitimate x86 devices report their architecture directly.
            emptyList()
        } else {
            emptyList()
        }
    }

    // Sensor presence and timing.

    private fun checkSensors(facts: VirtualObservation?): List<Finding> = buildList {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return@buildList

        // Recognize emulator-specific sensor names.
        val goldfishSensor = runCatching {
            sm.getSensorList(android.hardware.Sensor.TYPE_ALL).any {
                it.name.contains("goldfish", true) || it.vendor.contains("goldfish", true)
            }
        }.getOrDefault(false)
        facts?.sensors = true
        facts?.goldfish = goldfishSensor
        if (goldfishSensor) {
            add(
                Finding(
                    ruleId = "emulator.sensor_goldfish",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.EMULATOR,
                    framework = "goldfish",
                    detail = "Sensor named/vendor 'goldfish' present (emulator virtual sensor HAL)",
                    raw = emptyMap(),
                ),
            )
        }

        val hasAccelerometer = sm.getDefaultSensor(android.hardware.Sensor.TYPE_ACCELEROMETER) != null
        val hasGyroscope = sm.getDefaultSensor(android.hardware.Sensor.TYPE_GYROSCOPE) != null

        facts?.accel = hasAccelerometer
        facts?.gyro = hasGyroscope
        if (!hasAccelerometer && !hasGyroscope) {
            // Missing sensors alone are weak evidence.
            add(
                Finding(
                    ruleId = "emulator.sensors_absent",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.EMULATOR,
                    framework = null,
                    detail = "Both accelerometer and gyroscope absent (legal on low-end devices; requires emulator-signal resonance)",
                    raw = mapOf("accel" to "absent", "gyro" to "absent"),
                ),
            )
        } else {
            // Check for constant readings over time.
            addAll(checkSensorRhythm(sm, facts))
        }

        // Baseband presence is weak evidence.
        val hasTelephony = context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
        facts?.telephony = hasTelephony
        if (!hasTelephony) {
            add(
                Finding(
                    ruleId = "emulator.no_telephony",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.EMULATOR,
                    framework = null,
                    detail = "No telephony hardware (legal on Wi-Fi-only tablets; requires resonance)",
                    raw = mapOf("telephony" to "absent"),
                ),
            )
        }
    }

    /**
     * Bound the sampling window so a sensor check cannot dominate a scan.
     */
    private fun checkSensorRhythm(sm: SensorManager, facts: VirtualObservation?): List<Finding> {
        val result = HardwareViews.rhythm(sm) ?: return emptyList()
        val first = result.first
        val spanMs = result.spanMs
        facts?.samples = result.count
        facts?.spanMs = spanMs
        facts?.constant = result.constant
        return if (result.constant) {
            listOf(
                Finding(
                    ruleId = "emulator.sensor_constant",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.EMULATOR,
                    framework = null,
                    detail = "Accelerometer byte-identical across ${result.count} samples/${spanMs}ms — physically impossible with real MEMS thermal noise (virtual sensor: cloud-phone/emulator)",
                    raw = mapOf(
                        "samples" to result.count.toString(),
                        "spanMs" to spanMs.toString(),
                        "value" to "${first[0]},${first[1]},${first[2]}",
                    ),
                ),
            )
        } else emptyList()
    }

    private fun checkGlRenderer(facts: VirtualObservation?): List<Finding> = buildList {
        val renderer = HardwareViews.renderer() ?: return@buildList

        // Emulator-specific renderer.
        val emulatorGlPatterns = mapOf(
            "Translator" to "emulator_translator",
            "Bluestacks" to "bluestacks",
            "ttVM" to "tencent_gameloop",
            "VBox" to "vbox",
            "Android Emulator" to "avd",
        )
        facts?.gl = 0
        for ((index, entry) in emulatorGlPatterns.entries.withIndex()) {
            val (pattern, name) = entry
            if (renderer.contains(pattern, true)) {
                facts?.apply { this.gl = (this.gl ?: 0) or (1 shl index) }
                add(
                    Finding(
                        ruleId = "emulator.gl.$name",
                        collector = id,
                        confidence = Confidence.B,
                        category = Finding.Category.EMULATOR,
                        framework = name,
                        detail = "GL renderer matches emulator pattern: $pattern",
                        raw = mapOf("rendererHash" to renderer.hashCode().toString()),
                    ),
                )
            }
        }

        // Software rendering alone is weak evidence.
        if (renderer.contains("SwiftShader", true)) {
            facts?.apply { this.gl = (this.gl ?: 0) or 32 }
            add(
                Finding(
                    ruleId = "emulator.gl.swiftshader",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.EMULATOR,
                    framework = "swiftshader",
                    detail = "GL renderer is SwiftShader software rendering (legal on low-end devices; requires resonance)",
                    raw = mapOf("rendererHash" to renderer.hashCode().toString()),
                ),
            )
        }
    }

}
