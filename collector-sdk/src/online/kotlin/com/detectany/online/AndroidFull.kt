package com.detectany.online

import android.content.Context
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.platformtrial.BoundSample
import com.detectany.sdk.*
import com.google.protobuf.ByteString

/** Bind only the public Android v26 plan. No app table, service groups or active endpoint reader. */
internal fun androidFull(
    context: Context, paths: List<String>, endpoints: List<String>, properties: List<AndroidFullReaders.Predicate>,
    mounts: MountMemoryTargets, behavior: BehaviorTargets, instrument: InstrumentTargets,
    virtual: VirtualTargets, screen: ScreenSession, trace: LocalCoverage?,
    certificates: MountMemoryTargets.CertificateReader? = null,
): FullRead {
    val sources = AndroidFullReaders.onlineSources(context, paths, endpoints, properties, mounts,
        behavior, instrument, virtual, screen, certificates)
    return FullRead(sources.mapValues { (slot, reader) ->
        FullRead.Source { scan ->
            val snapshot = if (trace == null) reader.read() else trace.measure(slot.item.itemId) { reader.read() }
            check(snapshot.domains.isEmpty())
            check(slot == Slot.MOUNTS || (snapshot.groups.isEmpty() && snapshot.shared.isEmpty()))
            BoundSample.newBuilder().setScanId(scan).setItemId(slot.item.itemId)
                .setSample(ByteString.copyFrom(snapshot.data))
                .addAllGroups(snapshot.groups).addAllShared(snapshot.shared).build()
        }
    })
}
