package com.detectany.pilot.collector;

import android.content.Context;
import com.detectany.protocol.v1.SessionGrant;
import com.detectany.sdk.MountMemoryTargets;
import com.detectany.sdk.BehaviorTargets;
import com.detectany.sdk.InstrumentTargets;
import com.detectany.sdk.LocalAppTargets;
import com.detectany.sdk.AndroidFullReaders;
import com.detectany.sdk.FullCollectorSdk;
import com.detectany.sdk.LocalCollection;
import com.google.protobuf.ByteString;
import java.util.List;
import java.util.Map;
import com.detectany.protocol.AndroidFullV1.Slot;

/** Worker-thread sample. Only the authenticated host supplies the snapshot and trusted clock. */
public final class FullScan implements AutoCloseable {
    private final FullCollectorSdk sdk;

    public FullScan(int configuration, List<String> paths, List<String> sockets,
                    List<AndroidFullReaders.Predicate> properties) {
        sdk = AndroidFullReaders.v26(configuration, paths, sockets, properties);
    }

    public FullScan(int configuration, List<String> paths, List<String> sockets,
                    List<AndroidFullReaders.Predicate> properties, Context context, MountMemoryTargets targets) {
        sdk = AndroidFullReaders.v26WithMountMemory(configuration, paths, sockets, properties, context, targets);
    }

    public FullScan(int configuration, List<String> paths, List<String> sockets,
                    List<AndroidFullReaders.Predicate> properties, Context context,
                    MountMemoryTargets targets, BehaviorTargets behavior) {
        sdk = AndroidFullReaders.v26WithCodeBehavior(configuration, paths, sockets, properties, context,
                targets, behavior);
    }

    /** Only for an offline host. Keep all resulting bytes in local test memory. */
    public FullScan(int configuration, List<String> paths, List<String> sockets,
                    List<AndroidFullReaders.Predicate> properties, Context context,
                    MountMemoryTargets targets, BehaviorTargets behavior, LocalAppTargets apps,
                    InstrumentTargets instrument) {
        sdk = AndroidFullReaders.v26Offline(configuration, paths, sockets, properties, context,
                targets, behavior, apps, instrument);
    }

    /** Local comparison only. Additional readers cannot replace a built-in source. */
    public FullScan(int configuration, List<String> paths, List<String> sockets,
                    List<AndroidFullReaders.Predicate> properties, Context context,
                    MountMemoryTargets targets, BehaviorTargets behavior, LocalAppTargets apps,
                    InstrumentTargets instrument, Map<Slot, FullCollectorSdk.Reader> additional) {
        sdk = AndroidFullReaders.v26Offline(configuration, paths, sockets, properties, context,
                targets, behavior, apps, instrument, null, null, additional);
    }

    public FullCollectorSdk.Result collect(ByteString requestId, SessionGrant authenticatedGrant,
                                            byte[] response, long nowMs) {
        return sdk.collect(requestId, authenticatedGrant, response, nowMs);
    }

    public LocalCollection<FullCollectorSdk.Status> collectLocal() {
        return sdk.collectLocal();
    }

    @Override public void close() {
        sdk.close();
    }
}
