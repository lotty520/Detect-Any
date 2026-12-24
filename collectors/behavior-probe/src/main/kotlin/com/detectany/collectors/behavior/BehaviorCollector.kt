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
 * C8 compares observed runtime behavior with the configured signatures.
 */
class BehaviorCollector(
    private val ksuMagic1: Long = KSU_MAGIC1,
    private val ksuMagic2: Long = KSU_MAGIC2,
    private val apatch: SupercallSpec? = null,
    internal val legacyPrctlOption: Long? = null,
    private val tripleExecutor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
    private val configuredKsu: SupercallSpec? = null,
) : Collector {

    /** Read protocol constants from signature data. */
    constructor(
        supercalls: List<SupercallSpec>,
        tripleExecutor: TriplePathExecutor = TriplePathExecutor(JniSyscallBackend),
    ) : this(
        configuredKsu = supercalls.singleOrNull { it.family == "ksu_reboot" },
        ksuMagic1 = supercalls.firstOrNull { it.family == "ksu_reboot" }?.magic1 ?: KSU_MAGIC1,
        ksuMagic2 = supercalls.firstOrNull { it.family == "ksu_reboot" }?.magic2 ?: KSU_MAGIC2,
        apatch = supercalls.singleOrNull { it.family == "apatch_supercall" },
        legacyPrctlOption = supercalls.singleOrNull { it.family == "ksu_prctl" }?.magic1
            ?.takeIf { it in SupercallSpec.LEGACY_OPTION_RANGE },
        tripleExecutor = tripleExecutor,
    )

    override val id: CollectorId = CollectorId.C8_BEHAVIOR

    override fun collect(input: ScanInput): CollectorResult = collectRound {
        buildList {
            val abi = BehaviorProbes.processAbi(ProbeJni.compiledAbi(), android.os.Process.is64Bit())
            addAll(ksuSupercall(ksuMagic1, ksuMagic2, configuredKsu, abi))
            addAll(apatchSupercall(apatch, abi, offset = size))
            legacyPrctlOption?.let { addAll(legacyPrctl(it)) }
            addAll(selinuxLabelSemantics())
            addAll(nativebridgeSticky())
            addAll(ptraceResidue(tripleExecutor))
        }
    }

    // Keep state local to the scan because timed-out workers may finish later.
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

        /** SELinux labels to check. */
        val SELINUX_PROBE_LABELS = mapOf(
            "magisk" to "u:r:magisk:s0",
            "ksu_file" to "u:r:ksu_file:s0",
            "lsposed" to "u:r:lsposed:s0",
        )
        const val SELINUX_CONTROL_LABEL = "u:r:detectany_nonexistent_control:s0"
    }
}

/** Keep observations separate from signature-driven decisions. */
internal class BehaviorProbes {

    var meta: Map<String, String> = emptyMap()
        private set

    // Bind a verified observation to the protocol values used by this scan only.
    private fun mark(index: Int, rule: String, abi: String, protocol: String) {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(protocol.toByteArray())
            .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
        meta = meta + ("root.$index" to "$rule:1:$abi:$digest")
    }

    /** Validate the returned descriptor before accepting a KernelSU result. */
    fun ksuSupercall(
        magic1: Long, magic2: Long, configured: SupercallSpec?, abi: String,
        out: Array<String> = ProbeJni.ksuProbe(magic1, magic2, 0L, 0L),
    ): List<Finding> {
        val head = out.firstOrNull() ?: return emptyList()
        val ret = Regex("ret=(-?\\d+)").find(head)?.groupValues?.get(1)?.toLongOrNull()
        val errno = Regex("errno=(-?\\d+)").find(head)?.groupValues?.get(1)?.toIntOrNull()
        val newFds = out.drop(1)
        meta = meta + ("ksuRet" to head.substringBefore(";complete="))
        val trusted = configured?.family == "ksu_reboot" && configured.magic1 == magic1 &&
            configured.magic2 == magic2 && magic1 > 0 && magic2 > 0 &&
            abi in setOf("arm64-v8a", "armeabi-v7a") && ret != null && ret >= 0 &&
            head == "ret=$ret;errno=0;complete=1"
        return buildList {
            newFds.filter { it.contains("ksu_driver") }.forEach { fd ->
                if (trusted && fd == "anon_inode:[ksu_driver]") {
                    mark(size, "behavior.ksu_supercall", abi, "$magic1:$magic2")
                }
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

    /** APD-FR-002: Use the same observation for diagnostics and grading. */
    fun apatchSupercall(
        spec: SupercallSpec?,
        abi: String = processAbi(ProbeJni.compiledAbi(), android.os.Process.is64Bit()),
        allowed: () -> Boolean = { SyscallJni.svcNrAllowed(45L) },
        offset: Int = 0,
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
                    if (spec.family == "apatch_supercall" && result[1] == 0L) {
                        mark(offset, "behavior.apatch_supercall", abi, "$cmd:$expected:$key")
                    }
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
     * Support older kernels through the legacy interface.
     */
    fun legacyPrctl(option: Long): List<Finding> {
        if (option !in SupercallSpec.LEGACY_OPTION_RANGE) return emptyList()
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
                    detail = "prctl(0x${option.toString(16)}) returned $ret errno=${r[1]} (stock kernels return -EINVAL; legacy KSU trace)",
                    raw = mapOf("ret" to ret.toString(), "errno" to r[1].toString()),
                ),
            )
        } else {
            emptyList()
        }
    }


    /**
     * Compare SELinux errors with control results before attributing a difference.
     */
    fun selinuxLabelSemantics(): List<Finding> {
        val control = ProbeJni.selinuxLabelProbe(BehaviorCollector.SELINUX_CONTROL_LABEL)
        if (control[0] < 0L || control[1].toInt() != EINVAL) return emptyList() // Discard unsupported mechanisms.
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


    /** Check native bridge error state. */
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

    /** Compare tracing state across independent reads. */
    fun ptraceResidue(executor: TriplePathExecutor): List<Finding> {
        val findings = mutableListOf<Finding>()
        runCatching {
            val msg = ProbeJni.ptraceParentEventmsg()
            val ppid = readPpid()
            meta = meta + mapOf("ptraceMsg" to msg.toString(), "ppid" to ppid.toString())
            if (msg >= 0 && ppid > 0 && msg == ppid) {
                findings.add(
                    Finding(
                        ruleId = "behavior.ptrace_residue", // Absence of tracer residue cannot exclude injection.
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
        // Compare the three interface results.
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
        // The process name can contain spaces and parentheses. Read ppid after the state that
        // follows the last closing parenthesis.
        val after = stat.substringAfterLast(')')
        return after.trim().split(Regex("\\s+")).getOrNull(1)?.toLongOrNull() ?: -1
    }

    /**
     * Historical timing experiment.
     */
    fun supercallTimingSideChannel(): List<Finding> {
        // Disabled. The control showed path resolution costs rather than an independent signal.
        // Never emit a finding here.
        return emptyList()
        /*
         * Virtualization makes timing unreliable.
         */
    }

}
