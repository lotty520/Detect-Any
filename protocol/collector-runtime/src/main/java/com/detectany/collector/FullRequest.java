package com.detectany.collector;

import com.detectany.protocol.*;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.mounttrial.MountLayout;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.platformtrial.PostureSample;
import com.google.protobuf.MessageLite;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.Contract.Error.*;

/** Single-use local projection. Only known, bounded samples can become L2 payloads. */
public final class FullRequest {
    private final ByteString request;
    private final SessionGrant grant;
    private final int configuration;
    private final boolean localV3;
    private final long start;
    private final EnumMap<Slot, ObservationBlock> blocks = new EnumMap<>(Slot.class);
    private boolean closed;

    public FullRequest(ByteString request, SessionGrant grant, int configuration, long now) {
        this(request, grant, configuration, now, false);
    }

    public static FullRequest localFull(ByteString request, SessionGrant grant, long now) {
        return new FullRequest(request, grant, AndroidLocalV3.VERSION.getConfigVersion(), now, true);
    }

    private FullRequest(ByteString request, SessionGrant grant, int configuration, long now, boolean localV3) {
        require(request.size() == 16, BINDING);
        this.localV3 = localV3;
        this.request = request;
        this.grant = grant;
        this.configuration = configuration;
        this.start = now;
        authorize(now);
    }

    private void authorize(long now) {
        if (localV3) AndroidLocalV3.authorize(grant, now);
        else AndroidFullV1.authorize(configuration, grant, now);
    }

    private PlanItem item(Slot slot) {
        return localV3 ? AndroidLocalV3.ITEMS.get(slot.ordinal()) : slot.item;
    }

    public void add(Slot slot, byte[] bytes) {
        add(slot, bytes, Collections.emptyList(), Collections.emptyList(), Collections.emptyList());
    }

    public synchronized void add(Slot slot, byte[] bytes, List<Integer> groups,
                                 List<Integer> domains, List<Boolean> shared) {
        if (closed) throw new IllegalStateException("Closed round");
        closed = true;
        try {
            append(slot, bytes, groups, domains, shared);
            closed = false;
        } finally {
            if (closed) blocks.clear();
        }
    }

    private void append(Slot slot, byte[] bytes, List<Integer> groups,
                        List<Integer> domains, List<Boolean> shared) {
        require(!blocks.containsKey(slot) && groups.size() <= 64 && domains.size() <= 64 && shared.size() <= 64, PLAN);
        PlanItem p = item(slot);
        boolean properties = localV3 && slot == Slot.PROPERTIES;
        MessageLite sample = properties ? AndroidLocalV3.properties(bytes) : CollectionDecoder.fullSample(slot, bytes);
        int count = sample instanceof MountLayout ? ((MountLayout) sample).getOverlaysCount()
            : sample instanceof PostureSample ? ((PostureSample) sample).getServicesCount() : 0;
        BoundSample body = BoundSample.newBuilder().setScanId(grant.getScanId()).setItemId(p.getItemId())
            .setSample(sample.toByteString()).addAllGroups(groups).addAllDomains(domains).addAllShared(shared).build();
        AndroidFullV1.checkGroups(slot, body, count);
        ByteString payload = body.toByteString();
        require(payload.size() <= 2048, LIMIT);
        if (properties) {
            FullAvailability a = FullAvailability.of(sample);
            blocks.put(slot, header(p).setStatus(a.status)
                .setReason(a.status == ExecutionStatus.OK ? Reason.NONE : Reason.RESTRICTED)
                .setPayload(payload).setCoverage(AndroidLocalV3.coverage(a)).build());
            return;
        }
        // Other units count captured snapshots.
        blocks.put(slot, header(p)
            .setStatus(ExecutionStatus.OK).setReason(Reason.NONE).setPayload(payload)
            .setCoverage(ItemCoverage.newBuilder().setProgress(Progress.FINISHED)
                .setPlanned(1).setAttempted(1).setResolved(1)).build());
    }

    private static ObservationBlock.Builder header(PlanItem p) {
        return ObservationBlock.newBuilder().setItemId(p.getItemId()).setCollectorId(p.getCollectorId())
            .setCapabilityId(p.getCapabilityId()).setImplementationVersion(p.getImplementationVersion())
            .setSchemaId(p.getSchemaId()).setSchemaVersion(p.getSchemaVersion());
    }

    /** A source gap represents one planned snapshot, never a synthetic negative reading. */
    public synchronized void gap(Slot slot, ExecutionStatus status) {
        if (closed) throw new IllegalStateException("Closed round");
        closed = true;
        try {
            require(!blocks.containsKey(slot), PLAN);
            Reason reason;
            switch (status) {
                case NOT_CONFIGURED: reason = Reason.UNCONFIGURED; break;
                case PERMISSION_DENIED: reason = Reason.ACCESS_DENIED; break;
                case FAILED: reason = Reason.READ_FAILURE; break;
                default: throw new Contract.Rejection(PLAN);
            }
            boolean absent = status == ExecutionStatus.NOT_CONFIGURED;
            blocks.put(slot, header(item(slot)).setStatus(status).setReason(reason)
                .setCoverage(ItemCoverage.newBuilder().setPlanned(1).setAttempted(absent ? 0 : 1)
                    .setResolved(0).setProgress(absent ? Progress.NOT_STARTED : Progress.FINISHED)).build());
            closed = false;
        } finally {
            if (closed) blocks.clear();
        }
    }

    public synchronized byte[] finish(long now) {
        if (closed) throw new IllegalStateException("Closed round");
        closed = true;
        try {
            require(now >= start, PLAN);
            authorize(now);
            CollectionEnvelope envelope = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
                .setPlatform(AndroidFullV1.PLATFORM).setPlan(grant.getPlan()).setScanId(grant.getScanId())
                .addAllBlocks(blocks.values()).build();
            require(envelope.getSerializedSize() <= Limits.PILOT.envelope, LIMIT);
            EvaluationRequest result = EvaluationRequest.newBuilder().setMajor(1).setMinor(0)
                .setRequestId(request).setSessionId(grant.getSessionId()).setChallenge(grant.getChallenge())
                .setEnvelope(envelope.toByteString()).build();
            require(result.getSerializedSize() <= Limits.PILOT.frame, LIMIT);
            return result.toByteArray();
        } finally {
            blocks.clear();
        }
    }
}
