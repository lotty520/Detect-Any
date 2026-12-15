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
 * C10: 虚拟环境/模拟器检测 — 四维交叉（构建属性 / 硬件痕迹 / 容器特征 / GL 渲染器）。
 * 面向 Collector 接口，由 DetectionEngine 并行调度。
 *
 * 校准定级（calibration.md）：
 * - ro.kernel.qemu=1 → A（不可伪装）
 * - /dev/qemu_pipe, /dev/vboxguest → A（硬件设备节点）
 * - Build.CPU_ABI=ARM + cpuinfo=x86 → A（架构声明不一致）
 * - Build.FINGERPRINT 含 generic/goldfish → B
 * - 传感器/基带缺失 → C（需共振，低端设备合法缺失）
 * - SwiftShader GL → C（Android Go 低端设备合法）
 * - 容器路径 user≥10 → 不产出（Work Profile 合法）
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

    // ---- 构建属性检测 ----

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

        // A 级：ro.kernel.qemu = 1（不可伪装）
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

        // C 级：Cuttlefish（crosvm）形态——qemu 系向量对其全盲（2026-11-16 GitHub 审计补）；
        // 无实机矩阵证据，按 OEM 矩阵原则 C 起步（avd_name B 面若 cvd 设置则另行命中）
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

        // B 级：AVD 名属性（host 侧注入 ro 键；真机不存在。cuttlefish 同样设置——均为虚拟设备）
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
     * 防线 2：uid↔包名错位（C 级）。正常运行 getPackagesForUid(myUid) 必含自身包名
     * （共享 uid / :process 子进程同样成立）；VirtualApp 系容器内 myUid 属宿主 → 不含。
     * cgroup uid_ 段与 myUid 不一致为第二证据。成熟容器会 hook PMS 伪造——对抗面故 C 起步。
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

    /** 系统属性读取：JVM 镜像层优先，反射 android.os.SystemProperties 兜底。 */
    private fun sysprop(key: String): String? = (System.getProperty(key) as? String)
        ?: runCatching {
            val pi = Class.forName("android.os.SystemProperties")
            val get = pi.getMethod("get", String::class.java)
            get.invoke(null, key) as? String
        }.getOrNull()?.takeIf { it.isNotBlank() }

    // ---- 硬件痕迹检测 ----

    private fun checkHardwareArtifacts(): List<Finding> = buildList {
        val paths = listOf(
            "/dev/qemu_pipe" to "qemu",
            "/dev/goldfish_pipe" to "qemu", // 新内核 ranchu：pipe 驱动由 qemu_pipe 改名 goldfish_pipe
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
                        confidence = Confidence.A, // 硬件设备节点不可软件伪造
                        category = Finding.Category.EMULATOR,
                        framework = name,
                        detail = "Emulator hardware artifact: $path",
                        raw = mapOf("path" to path),
                    ),
                )
            }
        }
    }

    // ---- CPU 架构交叉验证 ----

    private fun checkCpuArchitecture(input: ScanInput): List<Finding> {
        val declaredAbi = Build.SUPPORTED_ABIS.firstOrNull() ?: return emptyList()
        val cpuInfo = runCatching { File("/proc/cpuinfo").readText() }.getOrDefault("")

        val isX86 = cpuInfo.contains("x86", true) || cpuInfo.contains("Intel", true) || cpuInfo.contains("AMD", true)
        val isArm = cpuInfo.contains("ARM", true) || cpuInfo.contains("Cortex", true)

        return if (isX86 && declaredAbi.startsWith("arm")) {
            // A 级：声明 ARM 但实际 x86 = 架构不一致 = 模拟器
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
            // CPU_ABI 本来就声明 x86 → 合法 x86 设备（Chromebook 等），不产出
            emptyList()
        } else {
            emptyList()
        }
    }

    // ---- 传感器检测（C 级，需共振）+ 传感器节律（恒定值 = 虚拟传感器物理特征） ----

    private fun checkSensors(): List<Finding> = buildList {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return@buildList

        // B 级：goldfish 虚拟传感器命名（模拟器 sensor HAL 特征；真实 MEMS 无此命名）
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
            // 传感器全缺失 → C 级（低端设备合法缺失，需与其他维度共振）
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
            // 节律检测：真实 MEMS 有热噪声，长时间完全恒定 = 虚拟传感器（云手机/部分模拟器）
            addAll(checkSensorRhythm(sm))
        }

        // 基带检测（C 级）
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
     * 传感器节律（恒定值检测）：真实加速度计静止时仍有 LSB 级热噪声抖动；
     * 足量样本内逐字节完全恒定 = 物理不可能 → 虚拟传感器（B 级）。
     * 判定门槛保守：≥16 样本 + 跨度 ≥100ms 全等才产出，规避低端量化噪声极端情形。
     * 采样窗口 ~150ms，不主导扫描时延。
     */
    private fun checkSensorRhythm(sm: SensorManager): List<Finding> {
        val accel = sm.getDefaultSensor(android.hardware.Sensor.TYPE_ACCELEROMETER) ?: return emptyList()
        val samples = java.util.concurrent.ConcurrentLinkedQueue<FloatArray>()
        val latch = java.util.concurrent.CountDownLatch(1)
        var startTime = 0L

        // registerListener 需要带 Looper 的线程；用一次性 HandlerThread
        val thread = android.os.HandlerThread("sensor-rhythm").apply { start() }
        var collected = false
        try {
            val listener = object : android.hardware.SensorEventListener {
                override fun onSensorChanged(e: android.hardware.SensorEvent) {
                    if (startTime == 0L) startTime = android.os.SystemClock.elapsedRealtime()
                    samples.add(floatArrayOf(e.values[0], e.values[1], e.values[2]))
                    // 跨度 >120ms 且样本够即收工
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

    // ---- 容器/多开检测（2026-11-17 多开识别三防线；判定逻辑在 ContainerMatching）----

    private fun checkContainer(): List<Finding> = buildList {
        // userId 语义分流（替代一刀切豁免）：
        // CLONE(999) = OEM 双开/分身 → C 级风控因子；PROFILE_OR_SECONDARY(10+) = 合法豁免；
        // MAIN(0) → 走容器路径检查 + uid 错位检查
        val userId = android.os.Process.myUserHandle().hashCode()
        // 主判据 API 30+：user-type 语义（isProfile && !isManaged → clone 类 profile；
        // P8 实证原生 CLONE 分到 userId=10，数值 999 仅 MIUI 老形态）。不可用则数值兜底。
        val um = runCatching { context.getSystemService(android.os.UserManager::class.java) }.getOrNull()
        val ctx: ContainerMatching.UserContext = if (android.os.Build.VERSION.SDK_INT >= 30 && um != null) {
            ContainerMatching.classifyProfile(
                // isProfile 为 API 33+：30–32 上此前靠 runCatching 吞 NoSuchMethodError 得 null → 数值兜底。
                // 行为不变；2026-12-14 lint 门禁覆盖库模块后改为显式分派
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
                        confidence = Confidence.C, // 多开是风控因子非作弊实锤（合法单开双开用户不该被定性）
                        category = Finding.Category.VIRTUAL_ENV,
                        framework = "clone_user",
                        detail = "Running in clone user (userId=999) — OEM dual-app/app-twin environment (legal feature; multi-account risk factor, weight-only)",
                        raw = mapOf("userId" to userId.toString()),
                    ),
                )
                return@buildList // clone user 的 data 路径体系本就不同，跳过主用户路径判据
            }
            ContainerMatching.UserContext.PROFILE_OR_SECONDARY -> return@buildList // work profile / 副用户：合法
            ContainerMatching.UserContext.MAIN -> Unit
        }

        // 防线 2：容器内 uid↔包名物理错位（getPackagesForUid 属宿主 → 不含自身；
        // /proc/self/cgroup 的 uid_ 段双证据）。现代容器 hook getFilesDir 令路径判据失效后的补强。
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

    // ---- G2: GL 渲染器指纹（calibration #6） ----
    // 模拟器特有的 GL_RENDERER/GL_VENDOR 字符串
    // SwiftShader → C 级（Android Go 低端设备合法使用）
    // Translator/VBox/Bluestacks/ttVM → B 级（仅模拟器出现）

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

        // B 级：仅模拟器出现的字符串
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

        // C 级：SwiftShader（低端设备合法，calibration #6）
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
