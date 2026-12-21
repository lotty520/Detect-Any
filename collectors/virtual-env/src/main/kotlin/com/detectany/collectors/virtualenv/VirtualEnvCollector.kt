package com.detectany.collectors.virtualenv

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.SensorManager
import android.opengl.GLES20
import android.os.Build
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import java.io.File

/**
 * C10 combines build, hardware, sensor and profile observations. Work profiles are legitimate.
 */
class VirtualEnvCollector(
    private val context: Context,
) : Collector {

    override val id: CollectorId = CollectorId.C10_VIRTUAL_ENV

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        findings += checkBuildProperties()
        findings += checkHardwareArtifacts()
        findings += checkCpuArchitecture(input)
        findings += checkSensors()
        findings += checkContainer()
        findings += checkGlRenderer()
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "fingerprint" to Build.FINGERPRINT.takeLast(30),
                "cpuAbi" to (Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"),
            ),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    // Build properties.

    private fun checkBuildProperties(): List<Finding> = buildList {
        EmulatorMatching.buildPatternHits(Build.FINGERPRINT, Build.MODEL, Build.PRODUCT, Build.HARDWARE).forEach { pattern ->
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

    /**
     * Start with weak evidence for UID and package discrepancies.
     */
    private fun checkUidOwnership(): List<Finding> {
        val mine = context.packageName
        val pkgs = runCatching {
            context.packageManager.getPackagesForUid(android.os.Process.myUid())
        }.getOrNull()
        val uidMismatch = pkgs != null && pkgs.isNotEmpty() && pkgs.none { it == mine }
        val cgroup = runCatching { java.io.File("/proc/self/cgroup").readText() }.getOrDefault("")
        val cgroupMismatch = ContainerMatching.cgroupUidMismatch(cgroup, android.os.Process.myUid())
        if (!uidMismatch && !cgroupMismatch) return emptyList()
        return listOf(
            Finding(
                ruleId = "virtual.uid_mismatch",
                collector = id,
                confidence = Confidence.C,
                category = Finding.Category.VIRTUAL_ENV,
                framework = null,
                detail = "uid/package ownership mismatch (packages-for-uid lacks self; or cgroup uid differs) — virtualization container artifact",
                raw = mapOf(
                    "pkgMissing" to uidMismatch.toString(),
                    "cgroupMismatch" to cgroupMismatch.toString(),
                ),
            ),
        )
    }

    /** Read the JVM property view first, then use the platform reader. */
    private fun sysprop(key: String): String? = (System.getProperty(key) as? String)
        ?: runCatching {
            val pi = Class.forName("android.os.SystemProperties")
            val get = pi.getMethod("get", String::class.java)
            get.invoke(null, key) as? String
        }.getOrNull()?.takeIf { it.isNotBlank() }

    // Hardware observations.

    private fun checkHardwareArtifacts(): List<Finding> = buildList {
        val paths = listOf(
            "/dev/qemu_pipe" to "qemu",
            "/dev/goldfish_pipe" to "qemu", // Kernel generations expose different pipe names.
            "/dev/socket/qemud" to "qemu",
            "/dev/vboxguest" to "vbox",
            "/proc/irq/9/vboxguest" to "vbox",
            "/data/bluestacks.prop" to "bluestacks",
            "/xbin/bstk" to "bluestacks",
        )
        for ((path, name) in paths) {
            if (File(path).exists()) {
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

    private fun checkCpuArchitecture(input: ScanInput): List<Finding> {
        val declaredAbi = Build.SUPPORTED_ABIS.firstOrNull() ?: return emptyList()
        val cpuInfo = runCatching { File("/proc/cpuinfo").readText() }.getOrDefault("")

        val isX86 = cpuInfo.contains("x86", true) || cpuInfo.contains("Intel", true) || cpuInfo.contains("AMD", true)
        val isArm = cpuInfo.contains("ARM", true) || cpuInfo.contains("Cortex", true)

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

    private fun checkSensors(): List<Finding> = buildList {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return@buildList

        // Recognize emulator-specific sensor names.
        val goldfishSensor = runCatching {
            sm.getSensorList(android.hardware.Sensor.TYPE_ALL).any {
                it.name.contains("goldfish", true) || it.vendor.contains("goldfish", true)
            }
        }.getOrDefault(false)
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
            addAll(checkSensorRhythm(sm))
        }

        // Baseband presence is weak evidence.
        val hasTelephony = context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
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
    private fun checkSensorRhythm(sm: SensorManager): List<Finding> {
        val accel = sm.getDefaultSensor(android.hardware.Sensor.TYPE_ACCELEROMETER) ?: return emptyList()
        val samples = java.util.concurrent.ConcurrentLinkedQueue<FloatArray>()
        val latch = java.util.concurrent.CountDownLatch(1)
        var startTime = 0L

        // Deliver callbacks on a dedicated handler thread.
        val thread = android.os.HandlerThread("sensor-rhythm").apply { start() }
        var collected = false
        try {
            val listener = object : android.hardware.SensorEventListener {
                override fun onSensorChanged(e: android.hardware.SensorEvent) {
                    if (startTime == 0L) startTime = android.os.SystemClock.elapsedRealtime()
                    samples.add(floatArrayOf(e.values[0], e.values[1], e.values[2]))
                    // Stop once enough readings span the minimum interval.
                    if (samples.size >= 24 ||
                        (samples.size >= 16 && android.os.SystemClock.elapsedRealtime() - startTime >= 120)
                    ) {
                        collected = true
                        latch.countDown()
                    }
                }

                override fun onAccuracyChanged(s: android.hardware.Sensor?, a: Int) {}
            }
            val handler = android.os.Handler(thread.looper)
            val registered = runCatching {
                sm.registerListener(listener, accel, android.hardware.SensorManager.SENSOR_DELAY_FASTEST, handler)
            }.isSuccess
            if (!registered) return emptyList()

            latch.await(300, java.util.concurrent.TimeUnit.MILLISECONDS)
            runCatching { sm.unregisterListener(listener) }

            if (!collected || samples.size < 16 || startTime == 0L) return emptyList()
            val spanMs = android.os.SystemClock.elapsedRealtime() - startTime
            if (spanMs < 100) return emptyList()

            val first = samples.first()
            val allConstant = samples.all { it[0] == first[0] && it[1] == first[1] && it[2] == first[2] }
            return if (allConstant) {
                listOf(
                    Finding(
                        ruleId = "emulator.sensor_constant",
                        collector = id,
                        confidence = Confidence.B,
                        category = Finding.Category.EMULATOR,
                        framework = null,
                        detail = "Accelerometer byte-identical across ${samples.size} samples/${spanMs}ms — physically impossible with real MEMS thermal noise (virtual sensor: cloud-phone/emulator)",
                        raw = mapOf(
                            "samples" to samples.size.toString(),
                            "spanMs" to spanMs.toString(),
                            "value" to "${first[0]},${first[1]},${first[2]}",
                        ),
                    ),
                )
            } else emptyList()
        } finally {
            thread.quitSafely()
        }
    }

    // Container and profile checks.

    private fun checkContainer(): List<Finding> = buildList {
        // Classify the user before applying path and UID checks.
        val userId = android.os.Process.myUserHandle().hashCode()
        // Prefer profile type and fall back to numeric classification.
        val um = runCatching { context.getSystemService(android.os.UserManager::class.java) }.getOrNull()
        val ctx: ContainerMatching.UserContext = if (android.os.Build.VERSION.SDK_INT >= 30 && um != null) {
            ContainerMatching.classifyProfile(
                // Check the API level explicitly before calling isProfile.
                isProfile = if (android.os.Build.VERSION.SDK_INT >= 33) runCatching { um.isProfile }.getOrNull() else null,
                isManagedProfile = runCatching { um.isManagedProfile }.getOrNull(),
            ) ?: ContainerMatching.classifyUser(userId)
        } else {
            ContainerMatching.classifyUser(userId)
        }
        when (ctx) {
            ContainerMatching.UserContext.CLONE -> {
                add(
                    Finding(
                        ruleId = "virtual.clone_user",
                        collector = id,
                        confidence = Confidence.C, // Cloning can be legitimate. Treat it as context.
                        category = Finding.Category.VIRTUAL_ENV,
                        framework = "clone_user",
                        detail = "Running in clone user (userId=999) — OEM dual-app/app-twin environment (legal feature; multi-account risk factor, weight-only)",
                        raw = mapOf("userId" to userId.toString()),
                    ),
                )
                return@buildList // Clone data paths differ from those of the primary user.
            }
            ContainerMatching.UserContext.PROFILE_OR_SECONDARY -> return@buildList // Exclude work profiles and secondary users where appropriate.
            ContainerMatching.UserContext.MAIN -> Unit
        }

        // Cross-check the process UID against independent package and cgroup observations.
        addAll(checkUidOwnership())

        val expectedPath = "/data/data/${context.packageName}"
        val actualPath = context.filesDir?.parentFile?.absolutePath ?: return@buildList

        if (actualPath != expectedPath && !actualPath.contains(context.packageName)) {
            add(
                Finding(
                    ruleId = "virtual.container.path",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.VIRTUAL_ENV,
                    framework = null,
                    detail = "Data-dir path anomaly: expected $expectedPath actual $actualPath (container signature)",
                    raw = mapOf("expected" to expectedPath.hashCode().toString(), "actual" to actualPath.hashCode().toString()),
                ),
            )
        }
    }

    // Classify renderer strings by specificity.

    private data class GlInfo(val renderer: String?, val vendor: String?)

    private fun queryGlInfo(): GlInfo = runCatching {
        val eglDisplay = android.opengl.EGL14.eglGetDisplay(android.opengl.EGL14.EGL_DEFAULT_DISPLAY)
        if (eglDisplay == android.opengl.EGL14.EGL_NO_DISPLAY) return@runCatching GlInfo(null, null)
        val ver = IntArray(2)
        if (!android.opengl.EGL14.eglInitialize(eglDisplay, ver, 0, ver, 1)) return@runCatching GlInfo(null, null)

        val attribs = intArrayOf(android.opengl.EGL14.EGL_RED_SIZE, 8, android.opengl.EGL14.EGL_GREEN_SIZE, 8, android.opengl.EGL14.EGL_BLUE_SIZE, 8, android.opengl.EGL14.EGL_SURFACE_TYPE, android.opengl.EGL14.EGL_PBUFFER_BIT, android.opengl.EGL14.EGL_NONE)
        var numConfigs = IntArray(1)
        val configs = arrayOfNulls<android.opengl.EGLConfig>(1)
        if (!android.opengl.EGL14.eglChooseConfig(eglDisplay, attribs, 0, configs, 0, 1, numConfigs, 0) || numConfigs[0] == 0) {
            android.opengl.EGL14.eglTerminate(eglDisplay)
            return@runCatching GlInfo(null, null)
        }

        val pbufferAttribs = intArrayOf(android.opengl.EGL14.EGL_WIDTH, 1, android.opengl.EGL14.EGL_HEIGHT, 1, android.opengl.EGL14.EGL_NONE)
        val surface = android.opengl.EGL14.eglCreatePbufferSurface(eglDisplay, configs[0], pbufferAttribs, 0)
        val ctxAttribs = intArrayOf(android.opengl.EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, android.opengl.EGL14.EGL_NONE)
        val context = android.opengl.EGL14.eglCreateContext(eglDisplay, configs[0], android.opengl.EGL14.EGL_NO_CONTEXT, ctxAttribs, 0)

        android.opengl.EGL14.eglMakeCurrent(eglDisplay, surface, surface, context)
        val renderer = android.opengl.GLES20.glGetString(android.opengl.GLES20.GL_RENDERER)
        val vendor = android.opengl.GLES20.glGetString(android.opengl.GLES20.GL_VENDOR)

        android.opengl.EGL14.eglMakeCurrent(eglDisplay, android.opengl.EGL14.EGL_NO_SURFACE, android.opengl.EGL14.EGL_NO_SURFACE, android.opengl.EGL14.EGL_NO_CONTEXT)
        android.opengl.EGL14.eglDestroySurface(eglDisplay, surface)
        android.opengl.EGL14.eglDestroyContext(eglDisplay, context)
        android.opengl.EGL14.eglTerminate(eglDisplay)
        GlInfo(renderer, vendor)
    }.getOrDefault(GlInfo(null, null))

    private fun checkGlRenderer(): List<Finding> = buildList {
        val gl = queryGlInfo() ?: return@buildList
        val renderer = gl.renderer ?: return@buildList

        // Emulator-specific renderer.
        val emulatorGlPatterns = mapOf(
            "Translator" to "emulator_translator",
            "Bluestacks" to "bluestacks",
            "ttVM" to "tencent_gameloop",
            "VBox" to "vbox",
            "Android Emulator" to "avd",
        )
        for ((pattern, name) in emulatorGlPatterns) {
            if (renderer.contains(pattern, true)) {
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
