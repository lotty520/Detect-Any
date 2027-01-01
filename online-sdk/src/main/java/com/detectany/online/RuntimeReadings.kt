package com.detectany.online

import android.content.Context
import com.detectany.core.nativeplatform.*
import com.detectany.core.nativeplatform.views.BehaviorViews
import com.detectany.core.nativeplatform.views.IntegrityViews
import com.detectany.core.nativeplatform.views.MapsParser
import com.detectany.protocol.ObservationV4.*
import com.detectany.sdk.internal.procBytes
import java.io.File
import java.io.IOException
import java.util.concurrent.CancellationException

private fun checkActive() {
    if (Thread.currentThread().isInterrupted) throw CancellationException()
}

internal fun integrityReading(app: Context): Reading {
    val lib = IntegrityViews.locateOwnLib(app,emptyList(),strict = true)
        ?: return Reading(State.UNAVAILABLE, emptyList())
    val maps = MapsParser.parseSnapshot(File("/proc/self/maps").procBytes(8 * 1024 * 1024))
    if (maps.size !in 1..16384) throw IOException("Map budget")
    val relocations = ElfJni.relocations(lib.diskPath)
    return integrityRows(IntegrityViews.entries(lib.diskPath,lib.base),relocations.isNotEmpty(),
        IntegrityViews.imports(relocations,lib.base,maps))
}

internal fun integrityRows(entries: Sequence<IntegrityViews.Entry>, relocated: Boolean,
    imports: Sequence<IntegrityViews.Import>): Reading {
    val rows = mutableListOf(Row("relocations",(if (relocated) "1" else "0").toByteArray()))
    val seen = mutableSetOf<Int>()
    for (entry in entries) {
        checkActive()
        if (entry.index !in 0 until IntegrityViews.entryCount || !seen.add(entry.index) || !entry.complete)
            throw IOException("Entry unavailable")
        rows.add(Row("entry:${entry.index}",(if (entry.equal) "1" else "0").toByteArray()))
    }
    var index = 0
    for (row in imports) {
        checkActive()
        if (!relocated || row.slot !in 1..IntegrityViews.importCount || index >= 64)
            throw IOException("Import budget")
        rows.add(Row("import:${index++}","${row.slot},${row.target.name}".toByteArray()))
    }
    return Reading(if (seen.size == IntegrityViews.entryCount) State.COMPLETE else State.PARTIAL, rows)
}

/** The original platform guards run before any optional operation. No response target is supplied. */
internal fun behaviorReading(): Reading {
    val abi = BehaviorViews.processAbi(ProbeJni.compiledAbi(),android.os.Process.is64Bit())
    val executor = TriplePathExecutor(JniSyscallBackend)
    return behaviorRows(abi,
        { ProbeJni.ksuProbe(NativeInputs.FIRST,NativeInputs.SECOND,0L,0L) },
        { SyscallJni.svcNrAllowed(45L) },
        { ProbeJni.apatchProbe(NativeInputs.ARGUMENT,NativeInputs.COMMAND) },
        { ProbeJni.prctlProbe(NativeInputs.OPTION,2L,0L,0L,0L) },
        ProbeJni::selinuxLabelProbe, ProbeJni::nativebridgeError,
        { path -> BehaviorViews.compare(executor.probe(path)) })
}

internal fun behaviorRows(abi: String, channel: () -> Array<String>, allowed: () -> Boolean,
    reply: () -> LongArray, legacy: () -> LongArray, label: (String) -> LongArray,
    bridge: () -> Int, compare: (String) -> BehaviorViews.Comparison): Reading {
    val rows = mutableListOf<Row>()
    fun emit(key: String, text: String) {
        checkActive()
        val value = text.toByteArray()
        if (value.size !in 1..Field.BEHAVIOR.maxBytes) throw IOException("Runtime budget")
        rows.add(Row(key,value))
    }
    fun pair(key: String, pair: LongArray) {
        if (pair.size != 2) throw IOException("Missing measurement")
        emit(key,pair.joinToString(","))
    }
    emit("abi",abi)
    val sample = channel()
    if (sample.size > 33) throw IOException("Descriptor budget")
    sample.forEachIndexed { i, value -> emit("row:$i",value) }
    checkActive()
    if (abi == "arm64-v8a" && allowed()) {
        val data = reply()
        if (data.size != 3) throw IOException("Missing measurement")
        pair("reply",data.copyOf(2))
    }
    checkActive()
    pair("legacy",legacy())
    val control = label("u:r:detectany_nonexistent_control:s0")
    pair("control",control)
    // Preserve the original control gate. Only Shark interprets the returned label measurements.
    if (control[0] >= 0 && control[1] == 22L) {
        listOf("u:r:magisk:s0","u:r:ksu_file:s0","u:r:lsposed:s0").forEachIndexed { index, name ->
            checkActive()
            pair("label:$index",label(name))
        }
    }
    checkActive()
    emit("bridge",bridge().toString())
    listOf("/system/lib64/libc.so","/system/bin/sh","/data/local/tmp").forEachIndexed { index, path ->
        checkActive()
        val relation = try { compare(path) } catch (_: SecurityException) { BehaviorViews.Comparison.UNAVAILABLE }
        emit("diff:$index",relation.name)
    }
    return Reading(State.COMPLETE,rows)
}
