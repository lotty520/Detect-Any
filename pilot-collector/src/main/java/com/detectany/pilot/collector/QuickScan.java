package com.detectany.pilot.collector;

import com.detectany.protocol.v1.SessionGrant;
import com.detectany.sdk.QuickCollectorSdk;
import com.detectany.sdk.LocalCollection;
import com.google.protobuf.ByteString;
import java.util.List;

/** A worker-thread consumer. Keep one instance for the lifetime of the local snapshot. */
public final class QuickScan implements AutoCloseable {
    private final QuickCollectorSdk sdk;

    public QuickScan(List<String> localPaths, List<String> localKeys, String localCondition) {
        sdk = new QuickCollectorSdk(localPaths, localKeys, localCondition);
    }

    public QuickCollectorSdk.Result collect(ByteString requestId, SessionGrant authenticatedGrant,
                                             byte[] frame, long nowMs) {
        return sdk.collect(requestId, authenticatedGrant, frame, nowMs);
    }

    public LocalCollection<QuickCollectorSdk.Status> collectLocal() {
        return sdk.collectLocal();
    }

    @Override public void close() {
        sdk.close();
    }
}
