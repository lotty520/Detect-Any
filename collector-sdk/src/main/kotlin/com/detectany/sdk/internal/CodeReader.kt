package com.detectany.sdk.internal

import android.content.Context
import com.detectany.core.nativeplatform.ElfJni
import com.detectany.core.nativeplatform.views.IntegrityViews
import com.detectany.core.nativeplatform.views.MapsParser
import com.detectany.protocol.runtimetrial.CodeState
import com.detectany.protocol.runtimetrial.Entry
import com.detectany.protocol.runtimetrial.ImportSlot
import com.detectany.protocol.runtimetrial.IntegritySample
import com.detectany.protocol.runtimetrial.Target
import com.detectany.sdk.FullCollectorSdk
import java.io.File

internal class CodeReader(private val context: Context) : FullCollectorSdk.Reader {
    override fun read(): FullCollectorSdk.Snapshot {
        // A mapping suffix alone is never sufficient to select the SDK's reference file.
        val loc = IntegrityViews.locateOwnLib(context, emptyList(), strict = true)
            ?: return FullCollectorSdk.Snapshot(unlocated())
        val maps = MapsParser.parseSnapshot(File("/proc/self/maps").procBytes(8 * 1024 * 1024))
        require(maps.size in 1..16384)
        val relocations = ElfJni.relocations(loc.diskPath)
        return FullCollectorSdk.Snapshot(encode(IntegrityViews.entries(loc.diskPath, loc.base),
            relocations.isNotEmpty(), IntegrityViews.imports(relocations, loc.base, maps)))
    }

    companion object {
        fun unlocated(): ByteArray = IntegritySample.newBuilder().setVersion(1)
            .setState(CodeState.CODESTATE_UNLOCATED).setRelocations(false).build().toByteArray()

        fun encode(entries: Sequence<IntegrityViews.Entry>, relocations: Boolean,
                   imports: Sequence<IntegrityViews.Import>): ByteArray {
            val states = MutableList(IntegrityViews.entryCount) { Entry.ENTRY_UNAVAILABLE }
            for (entry in entries) {
                require(entry.complete && states[entry.index] == Entry.ENTRY_UNAVAILABLE)
                states[entry.index] = if (entry.equal) Entry.ENTRY_EQUAL else Entry.ENTRY_DIFFERENT
            }
            val out = IntegritySample.newBuilder().setVersion(1).setState(CodeState.CODESTATE_LOCATED)
                .addAllEntries(states).setRelocations(relocations)
            for (row in imports) {
                require(relocations && out.slotsCount < 64 && row.slot in 1..IntegrityViews.importCount)
                out.addSlots(ImportSlot.newBuilder().setSymbol(row.slot)
                    .setTarget(Target.valueOf("TARGET_" + row.target.name)))
            }
            return out.build().toByteArray().also { require(it.size <= 512) }
        }
    }
}
