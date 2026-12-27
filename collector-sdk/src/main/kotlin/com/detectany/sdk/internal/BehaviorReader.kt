package com.detectany.sdk.internal

import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.core.nativeplatform.views.BehaviorViews
import com.detectany.protocol.runtimetrial.*
import com.detectany.sdk.BehaviorTargets
import com.detectany.sdk.FullCollectorSdk

/** Fixed JNI operations only. Fresh buffers per invocation, no shared diagnostics. */
internal class BehaviorReader(private val table: BehaviorTargets) : FullCollectorSdk.Reader {
    override fun read(): FullCollectorSdk.Snapshot {
        val abi = BehaviorViews.processAbi(ProbeJni.compiledAbi(), android.os.Process.is64Bit())
        val out = channel(abi, ProbeJni.ksuProbe(table.first, table.second, 0L, 0L), table.descriptor)
        val response = BehaviorViews.reply(abi, table.expected, { SyscallJni.svcNrAllowed(45L) }) {
            ProbeJni.apatchProbe(table.key, table.command)
        }
        out.reply = Reply.valueOf("REPLY_" + response.reply.name)
        val legacy = ProbeJni.prctlProbe(table.option, 2L, 0L, 0L, 0L)
        check(legacy.size == 2)
        out.legacy = if (legacy[0] == -22L) Legacy.LEGACY_DEFAULT else Legacy.LEGACY_OTHER
        out.addAllLabels(labels(table.control, table.labels, ProbeJni::selinuxLabelProbe))
        out.bridge = when (ProbeJni.nativebridgeError()) {
            0 -> Bridge.BRIDGE_CLEAR
            1 -> Bridge.BRIDGE_STICKY
            else -> Bridge.BRIDGE_UNKNOWN
        }
        val executor = TriplePathExecutor(JniSyscallBackend)
        for (path in table.paths) {
            val state = try {
                BehaviorViews.compare(executor.probe(path))
            } catch (_: SecurityException) {
                BehaviorViews.Comparison.UNAVAILABLE
            }
            out.addComparisons(Comparison.valueOf("COMPARISON_" + state.name))
        }
        val bytes = out.build().toByteArray()
        require(bytes.size <= 512)
        return FullCollectorSdk.Snapshot(bytes)
    }

    companion object {
        fun labels(control: String, targets: List<String>, read: (String) -> LongArray): List<Label> {
            val result = BehaviorViews.labels(control, targets, read)
            if (result.isEmpty()) return List(targets.size) { Label.LABEL_UNAVAILABLE }
            return result.map { Label.valueOf("LABEL_" + it.name) }
        }

        fun channel(abi: String, rows: Array<String>, marker: String): BehaviorSample.Builder {
            val out = BehaviorSample.newBuilder().setVersion(1).setFailed(false)
                .setAbi(when (abi) {
                    "arm64-v8a" -> Abi.ABI_ARM64
                    "armeabi-v7a" -> Abi.ABI_ARM32
                    else -> Abi.ABI_UNKNOWN
                })
            val head = rows.firstOrNull() ?: return out.setChannel(Channel.CHANNEL_NO_RESULT)
            out.channel = if (BehaviorViews.complete(abi, head)) Channel.CHANNEL_COMPLETE
                else Channel.CHANNEL_INCOMPLETE
            for (index in 1 until rows.size) {
                val fd = rows[index]
                if (!fd.contains(marker)) continue
                require(out.descriptorsCount < 32)
                out.addDescriptors(fd == "anon_inode:[$marker]")
            }
            return out
        }
    }
}
