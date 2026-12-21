package com.detectany.collectors.behavior

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.SupercallSpec
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.nativeplatform.TriplePathExecutor

/**
 * C8 接口行为（任务 3.8）：KSU reboot supercall / APatch syscall45 / 旧 prctl /
 * SELinux errno 语义 / 三路 diff / NativeBridgeError / ptrace 注入残留。
 * 全部 magic/参数可经特征数据下发（Phase 1 用内置默认值）。
 */
class BehaviorCollector(
    private val ksuMagic1: Long = KSU_MAGIC1,
    private val ksuMagic2: Long = KSU_MAGIC2,
    private val apatch: SupercallSpec? = null,
    private val legacyPrctlOption: Long = LEGACY_KSU_OPTION,
    private val tripleExecutor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
) : Collector {

    /** 特征数据装配工厂（specs：magic MUST 来自特征数据，MUST NOT 编译期写死）。 */
    constructor(
        supercalls: List<SupercallSpec>,
        tripleExecutor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
    ) : this(
        ksuMagic1 = supercalls.firstOrNull { it.family == "ksu_reboot" }?.magic1 ?: KSU_MAGIC1,
        ksuMagic2 = supercalls.firstOrNull { it.family == "ksu_reboot" }?.magic2 ?: KSU_MAGIC2,
        apatch = supercalls.singleOrNull { it.family == "apatch_supercall" },
        legacyPrctlOption = supercalls.firstOrNull { it.family == "legacy_ksu_prctl" }?.magic1 ?: LEGACY_KSU_OPTION,
        tripleExecutor = tripleExecutor,
    )

    override val id: CollectorId = CollectorId.C8_BEHAVIOR

    override fun collect(input: ScanInput): CollectorResult = collectRound {
        buildList {
            addAll(ksuSupercall(ksuMagic1, ksuMagic2))
            addAll(apatchSupercall(apatch))
            addAll(legacyPrctl(legacyPrctlOption))
            addAll(selinuxLabelSemantics())
            addAll(nativebridgeSticky())
            addAll(ptraceResidue(tripleExecutor))
        }
    }

    // 扫描超时后线程仍可能返回。每轮持有自己的元数据，阻塞时丢弃部分结果。
    internal fun collectRound(probe: BehaviorProbes.() -> List<Finding>): CollectorResult = try {
        val round = BehaviorProbes()
        val findings = round.probe()
        CollectorResult(id, CollectorResult.Status.OK, findings, round.meta)
    } catch (e: Throwable) {
        CollectorResult(id, CollectorResult.Status.BLOCKED, meta = mapOf("error" to e.javaClass.simpleName))
    }

    companion object {
        const val KSU_MAGIC1 = 0xDEADBEEFL
        const val KSU_MAGIC2 = 0xCAFEBABEL

        /** 旧版 KSU prctl option（v1.0.5 及以前） */
        const val LEGACY_KSU_OPTION = 0xDEADBEEFL

        /** SELinux 探测 label 集（PayPal 2026 向量） */
        val SELINUX_PROBE_LABELS = mapOf(
            "magisk" to "u:r:magisk:s0",
            "ksu_file" to "u:r:ksu_file:s0",
            "lsposed" to "u:r:lsposed:s0",
        )
        const val SELINUX_CONTROL_LABEL = "u:r:detectany_nonexistent_control:s0"
    }
}

/** 行为探针（采集层薄封装；判定常量进 Finding，规则层可复核）。 */
internal class BehaviorProbes {

    var meta: Map<String, String> = emptyMap()
        private set

    /** KSU 系：reboot 双魔数 → fd 表新增 anon_inode（未授权命令 -EPERM 可区分）。 */
    fun ksuSupercall(magic1: Long, magic2: Long): List<Finding> {
        val out = ProbeJni.ksuProbe(magic1, magic2, 0L, 0L)
        val head = out.firstOrNull() ?: return emptyList()
        val ret = Regex("ret=(-?\\d+)").find(head)?.groupValues?.get(1)?.toLongOrNull()
        val errno = Regex("errno=(-?\\d+)").find(head)?.groupValues?.get(1)?.toIntOrNull()
        val newFds = out.drop(1)
        meta = meta + ("ksuRet" to head)
        return buildList {
            newFds.filter { it.contains("ksu_driver") }.forEach { fd ->
                add(
                    Finding(
                        ruleId = "behavior.ksu_supercall",
                        collector = CollectorId.C8_BEHAVIOR,
                        confidence = Confidence.B,
                        category = Finding.Category.ROOT_KERNEL,
                        framework = "ksu",
                        detail = "reboot dual-magic probe obtained fd: $fd (KSU v2.0+ supercall installed)",
                        raw = mapOf("fd" to fd, "ret" to (ret?.toString() ?: "?"), "errno" to (errno?.toString() ?: "?")),
                    ),
                )
            }
        }
    }

    /** APD-FR-002：只调用一次，诊断与发现使用同一个返回值。 */
    fun apatchSupercall(
        spec: SupercallSpec?,
        abi: String = processAbi(ProbeJni.compiledAbi(), android.os.Process.is64Bit()),
        allowed: () -> Boolean = { SyscallJni.svcNrAllowed(45L) },
        invoke: (String, Long) -> LongArray = { key, cmd -> ProbeJni.apatchProbe(key, cmd) },
    ): List<Finding> {
        fun diagnostic(outcome: String, reason: String) {
            meta = meta + mapOf("apd.abi" to abi, "apd.outcome" to outcome, "apd.reason" to reason)
        }
        val key = spec?.superkey
        val cmd = spec?.helloCmd
        val expected = spec?.helloMagic
        when {
            abi == "armeabi-v7a" -> diagnostic("UNSUPPORTED", "ABI")
            abi != "arm64-v8a" -> diagnostic("UNKNOWN", "NO_RESULT")
            key.isNullOrBlank() || cmd == null || cmd <= 0 || expected == null || expected <= 0 ->
                diagnostic("NOT_RUN", "CONFIG")
            !allowed() -> diagnostic("NOT_RUN", "GATED")
            else -> {
                val result = invoke(key, cmd)
                check(result.size == 3)
                val ret = result[0]
                meta = meta + mapOf("apatchRet" to ret.toString(), "apatchErrno" to result[1].toString(),
                    "apatchNs" to result[2].toString())
                if (ret == expected) {
                    diagnostic("MATCH", "NONE")
                    return listOf(Finding(
                        ruleId = "behavior.apatch_supercall",
                        collector = CollectorId.C8_BEHAVIOR,
                        confidence = Confidence.B,
                        category = Finding.Category.ROOT_KERNEL,
                        framework = "apatch",
                        detail = "APatch supercall HELLO returned 0x${ret.toString(16)}",
                        raw = mapOf("ret" to ret.toString(16)),
                    ))
                }
                diagnostic("NO_MATCH", if (result[1] > 0) "NATIVE_ERROR" else "OTHER_RETURN")
            }
        }
        return emptyList()
    }

    companion object {
        private const val EINVAL = 22
        private const val EPERM = 1

        fun processAbi(compiled: String, is64Bit: Boolean): String = when {
            compiled == "arm64-v8a" && is64Bit -> compiled
            compiled == "armeabi-v7a" && !is64Bit -> compiled
            else -> "unknown"
        }
    }

    /**
     * 旧版 KSU（存量老内核）：prctl(0xDEADBEEF)。
     * 原厂内核的裸 svc 返回 -EINVAL 本体（-22，errno 不置位）——API 35 实测；
     * 返回其他值（0/正数/版本号）即为被 hook 的旧版 KSU 存量特征。
     */
    fun legacyPrctl(option: Long = BehaviorCollector.LEGACY_KSU_OPTION): List<Finding> {
        val r = ProbeJni.prctlProbe(option, 2L, 0L, 0L, 0L)
        val ret = r[0]
        meta = meta + mapOf("legacyPrctlRet" to ret.toString(), "legacyPrctlErrno" to r[1].toString())
        return if (ret != -EINVAL.toLong()) {
            listOf(
                Finding(
                    ruleId = "behavior.legacy_prctl",
                    collector = CollectorId.C8_BEHAVIOR,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_KERNEL,
                    framework = "ksu",
                    detail = "prctl(0xDEADBEEF) returned $ret errno=${r[1]} (stock kernels return -EINVAL; legacy KSU trace)",
                    raw = mapOf("ret" to ret.toString(), "errno" to r[1].toString()),
                ),
            )
        } else {
            emptyList()
        }
    }


    /**
     * SELinux errno 语义：EINVAL=label 不存在 / EPERM=label 存在但禁止。
     * 对照 label 必须返回 EINVAL 才认为机制可用（部分 ROM 对 attr 写入有别的行为）。
     */
    fun selinuxLabelSemantics(): List<Finding> {
        val control = ProbeJni.selinuxLabelProbe(BehaviorCollector.SELINUX_CONTROL_LABEL)
        if (control[0] < 0L || control[1].toInt() != EINVAL) return emptyList() // 机制不可用，不采信
        return buildList {
            for ((name, label) in BehaviorCollector.SELINUX_PROBE_LABELS) {
                val r = ProbeJni.selinuxLabelProbe(label)
                if (r[0] < 0L) continue
                if (r[1].toInt() == EPERM) {
                    add(
                        Finding(
                            ruleId = "behavior.selinux_label.$name",
                            collector = CollectorId.C8_BEHAVIOR,
                            confidence = Confidence.B,
                            category = when (name) {
                                "lsposed" -> Finding.Category.HOOK
                                else -> Finding.Category.ROOT_KERNEL
                            },
                            framework = name,
                            detail = "SELinux domain exists: $label (EPERM vs control EINVAL)",
                            raw = mapOf("label" to label, "errno" to "1"),
                        ),
                    )
                }
            }
        }
    }


    /** NativeBridgeError() 粘滞标志（ZN/ReZygisk）。 */
    fun nativebridgeSticky(): List<Finding> {
        val r = ProbeJni.nativebridgeError()
        meta = meta + ("nativebridgeError" to r.toString())
        return if (r == 1) {
            listOf(
                Finding(
                    ruleId = "behavior.nativebridge_sticky",
                    collector = CollectorId.C8_BEHAVIOR,
                    confidence = Confidence.B,
                    category = Finding.Category.ZYGISK,
                    framework = null,
                    detail = "NativeBridgeError()=true (NativeBridge load attempted, exposed even after property restoration)",
                    raw = mapOf("hadError" to "true"),
                ),
            )
        } else {
            emptyList()
        }
    }

    /** ptrace 残留 + 三路 diff（父进程 = zygote，eventmsg==zygote pid 即注入）。 */
    fun ptraceResidue(executor: TriplePathExecutor): List<Finding> {
        val findings = mutableListOf<Finding>()
        runCatching {
            val msg = ProbeJni.ptraceParentEventmsg()
            val ppid = readPpid()
            meta = meta + mapOf("ptraceMsg" to msg.toString(), "ppid" to ppid.toString())
            if (msg >= 0 && ppid > 0 && msg == ppid) {
                findings.add(
                    Finding(
                        ruleId = "behavior.ptrace_residue", // A4: NeoZygisk ≥10-30 清除残留，对该分支即将失效；ReZygisk 仍 A 级
                        collector = CollectorId.C8_BEHAVIOR,
                        confidence = Confidence.A,
                        category = Finding.Category.ZYGISK,
                        framework = null,
                        detail = "Parent (zygote=$ppid) has injection-residue eventmsg (ZN/ReZygisk/NeoZygisk pattern)",
                        raw = mapOf("msg" to msg.toString(), "ppid" to ppid.toString()),
                    ),
                )
            }
        }
        // 三路 diff（接口行为的一致性证据）
        for (path in listOf("/system/lib64/libc.so", "/system/bin/sh", "/data/local/tmp")) {
            runCatching {
                val diff = executor.probe(path)
                diff.svcVsLibc?.let { m ->
                    findings.add(
                        Finding(
                            ruleId = "behavior.triple_diff",
                            collector = CollectorId.C8_BEHAVIOR,
                            confidence = Confidence.A,
                            category = Finding.Category.HOOK,
                            framework = null,
                            detail = "triple-path diff mismatch @ $path: ${m.kind} ${m.detail}",
                            raw = mapOf("path" to path, "kind" to m.kind.name),
                        ),
                    )
                }
            }
        }
        return findings
    }

    private fun readPpid(): Long {
        val stat = runCatching { java.io.File("/proc/self/stat").readText() }.getOrNull() ?: return -1
        // 格式：pid (comm) state ppid ...；comm 可能含空格，取最右括号后第 2 个字段
        val after = stat.substringAfterLast(')')
        return after.trim().split(Regex("\\s+")).getOrNull(1)?.toLongOrNull() ?: -1
    }

    /**
     * 时序侧信道：syscall 45 (truncate) 被 APatch supercall handler hook，
     * 每次调用都做 superkey 字符串比对后才 fall through → 额外开销。
     * 对比 syscall 46 (ftruncate, 未被 hook)：差值 = supercall handler 处理时间。
     *
     * 原厂内核：45 ≈ 46（同为文件系统调用，成本相近）
     * APatch 内核：45 > 46（多出 key 比对开销，典型 100-500ns）
     */
    fun supercallTimingSideChannel(): List<Finding> {
        // ⛔ 已禁用（2026-11-09 差分测量证伪）
        // 差分对照组（newfstatat/fstat）证明：truncate vs ftruncate 的差异
        // 是路径解析成本（~2000ns），不是 supercall 开销。
        // APatch supercall handler 的净开销 < 噪声底（差分结果 -202ns ≈ 0）。
        // 之前的 200ns 阈值把路径解析天然差误判为 supercall → 假阳性。
        // 保留方法体用于未来改进（如纳秒级 TSC 访问），当前不产出 Finding。
        return emptyList()
        /*
        // 模拟器/QEMU 上跳过——虚拟化使所有 syscall 时序不可靠（2026-11-09 模拟器误报实证）
        val isQemu = (System.getProperty("ro.kernel.qemu") == "1") ||
            android.os.Build.FINGERPRINT.contains("generic", true) ||
            android.os.Build.HARDWARE.contains("goldfish", true) ||
            android.os.Build.HARDWARE.contains("ranchu", true) ||
            android.os.Build.PRODUCT.contains("sdk_gphone", true)
        if (isQemu) {
            meta = meta + mapOf("timingSkipped" to "emulator")
            return emptyList()
        }

        val timing = runCatching { ProbeJni.supercallTiming(2000) }.getOrNull()
            ?: return emptyList()

        val truncateNs = timing[0]   // syscall 45 (hooked)
        val ftruncateNs = timing[1]  // syscall 46 (not hooked)
        val getpidNs = timing[2]     // baseline
        val overheadNs = truncateNs - ftruncateNs
        meta = meta + mapOf(
            "timingTruncate" to truncateNs.toString(),
            "timingFtruncate" to ftruncateNs.toString(),
            "timingGetpid" to getpidNs.toString(),
            "timingOverhead" to overheadNs.toString(),
        )

        // APatch 的 superkey 比对至少要做一次字符串比较 + 分支判断
        // 阈值：overhead > 200ns 且 > getpid 的 2 倍（排除调度噪声）
        // 这不需要 manager 在装——内核里的 hook 每次调用都在
        val thresholdNs = 200L
        val isSignificant = overheadNs > thresholdNs && overheadNs > getpidNs * 2

        return if (isSignificant) {
            listOf(
                Finding(
                    ruleId = "behavior.supercall_timing",
                    collector = CollectorId.C8_BEHAVIOR,
                    confidence = Confidence.B,
                    category = Finding.Category.ROOT_KERNEL,
                    framework = "apatch",
                    detail = "syscall 45 slower than 46 by ${overheadNs}ns (threshold ${thresholdNs}ns)",
                    raw = mapOf(
                        "truncateNs" to truncateNs.toString(),
                        "ftruncateNs" to ftruncateNs.toString(),
                        "getpidNs" to getpidNs.toString(),
                        "overheadNs" to overheadNs.toString(),
                    ),
                ),
            )
        } else emptyList()
        */
    }

}
