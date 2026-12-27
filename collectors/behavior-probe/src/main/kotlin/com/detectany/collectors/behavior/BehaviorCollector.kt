package com.detectany.collectors.behavior

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ObservedRound
import com.detectany.core.nativeplatform.views.BehaviorViews
import com.detectany.collectors.behavior.BehaviorObservation.*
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

    fun observeOnce(expected: List<SupercallSpec>): ObservedRound<BehaviorObservation> {
        require(expected.size == 3 && configuredKsu != null && apatch != null && legacyPrctlOption != null &&
            configuredKsu == expected.singleOrNull { it.family == "ksu_reboot" } &&
            configuredKsu.magic1 == ksuMagic1 && configuredKsu.magic2 == ksuMagic2 &&
            apatch == expected.singleOrNull { it.family == "apatch_supercall" } &&
            legacyPrctlOption == expected.singleOrNull { it.family == "ksu_prctl" }?.magic1)
        return ObservedRound(this) {
            val facts = BehaviorObservation()
            val result = runProbes(facts)
            result to if (result.status == CollectorResult.Status.BLOCKED) {
                BehaviorObservation().apply { failed = true }
            } else facts.takeIf { it.valid }
        }
    }

    override fun collect(input: ScanInput): CollectorResult = runProbes(null)

    private fun runProbes(facts: BehaviorObservation?): CollectorResult = collectRound(facts) {
        buildList {
            val abi = BehaviorProbes.processAbi(ProbeJni.compiledAbi(), android.os.Process.is64Bit())
            facts?.abi = when (abi) {
                "arm64-v8a" -> Abi.ARM64
                "armeabi-v7a" -> Abi.ARM32
                else -> Abi.UNKNOWN
            }
            addAll(ksuSupercall(ksuMagic1, ksuMagic2, configuredKsu, abi))
            addAll(apatchSupercall(apatch, abi, offset = size))
            legacyPrctlOption?.let { addAll(legacyPrctl(it)) }
            addAll(selinuxLabelSemantics())
            addAll(nativebridgeSticky())
            addAll(tripleDifferences(tripleExecutor))
        }
    }

    // Keep state local to the scan because timed-out workers may finish later.
    internal fun collectRound(
        facts: BehaviorObservation? = null, probe: BehaviorProbes.() -> List<Finding>,
    ): CollectorResult = try {
        val round = BehaviorProbes(facts)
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
        internal val comparisonPaths = listOf("/system/lib64/libc.so", "/system/bin/sh", "/data/local/tmp")
        fun localComparisonPath(slot: Int) = comparisonPaths[slot - 1]
    }
}

/** Keep observations separate from signature-driven decisions. */
internal class BehaviorProbes(private val facts: BehaviorObservation? = null) {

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
            BehaviorViews.complete(abi, head)
        facts?.channel = if (trusted) Channel.COMPLETE else Channel.INCOMPLETE
        return buildList {
            newFds.filter { it.contains("ksu_driver") }.forEach { fd ->
                facts?.descriptor(fd == "anon_inode:[ksu_driver]")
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
            abi == "armeabi-v7a" -> {
                facts?.reply = Reply.UNSUPPORTED
                diagnostic("UNSUPPORTED", "ABI")
            }
            abi != "arm64-v8a" -> diagnostic("UNKNOWN", "NO_RESULT")
            key.isNullOrBlank() || cmd == null || cmd <= 0 || expected == null || expected <= 0 ->
                diagnostic("NOT_RUN", "CONFIG")
            else -> {
                val response = BehaviorViews.reply(abi, expected, allowed) { invoke(key, cmd) }
                facts?.reply = Reply.valueOf(response.reply.name)
                if (response.reply == BehaviorViews.Reply.GATED) {
                    diagnostic("NOT_RUN", "GATED")
                    return emptyList()
                }
                val result = checkNotNull(response.local)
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

        fun processAbi(compiled: String, is64Bit: Boolean) = BehaviorViews.processAbi(compiled, is64Bit)
    }

    /**
     * Support older kernels through the legacy interface.
     */
    fun legacyPrctl(option: Long): List<Finding> {
        if (option !in SupercallSpec.LEGACY_OPTION_RANGE) return emptyList()
        val r = ProbeJni.prctlProbe(option, 2L, 0L, 0L, 0L)
        val ret = r[0]
        facts?.legacy = if (ret == -EINVAL.toLong()) Legacy.DEFAULT else Legacy.OTHER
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
        val labels = BehaviorCollector.SELINUX_PROBE_LABELS
        val rows = BehaviorViews.labels(BehaviorCollector.SELINUX_CONTROL_LABEL, labels.values, ProbeJni::selinuxLabelProbe)
        return buildList {
            for ((index, row) in rows.withIndex()) {
                facts?.label(Label.valueOf(row.name))
                if (row == BehaviorViews.Label.DENIED) {
                    val (name, label) = labels.entries.elementAt(index)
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
        facts?.bridge = when (r) {
            1 -> Bridge.STICKY
            0 -> Bridge.CLEAR
            else -> Bridge.UNKNOWN
        }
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

    fun tripleDifferences(executor: TriplePathExecutor): List<Finding> {
        val findings = mutableListOf<Finding>()
        // Compare the three interface results.
        for (path in BehaviorCollector.comparisonPaths) {
            var comparison = Comparison.UNAVAILABLE
            runCatching {
                val diff = executor.probe(path)
                if (facts != null) {
                    comparison = Comparison.valueOf(BehaviorViews.compare(diff).name)
                }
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
            facts?.path(comparison)
        }
        return findings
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
