package com.detectany.engine;

import com.detectany.protocol.*;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.v1.ExecutionStatus;
import com.detectany.protocol.v1.ObservationBlock;
import com.detectany.protocol.v1.SessionGrant;
import com.google.protobuf.ByteString;
import java.util.*;
import static com.detectany.engine.AcceptedFacts.Status;
import static com.detectany.engine.FullBatch.*;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.Contract.Error.*;

/** Admit blocks in trusted plan order. Absent or invalid rows never become negative observations. */
public final class FullIngress {
    private FullIngress() {}

    public static FullBatch validate(byte[] bytes, ByteString request, SessionGrant grant, long now, Profile profile) {
        AndroidFullV1.authorize(profile.configuration, grant, now);
        Source[] sources = Source.values();
        require(sources.length == grant.getItemsCount(), PLAN);
        Map<Integer, ObservationBlock> blocks = Wire.fullBlocks(bytes, request, grant);
        Set<Integer> unexpected = new HashSet<>(blocks.keySet());
        EnumMap<Source, Item> items = new EnumMap<>(Source.class);
        EnumMap<Source, Status> gaps = new EnumMap<>(Source.class);
        for (Source source : sources) {
            AndroidFullV1.Slot slot = AndroidFullV1.Slot.valueOf(source.name());
            require(slot.item.getItemId() == source.key, PLAN);
            if (!unexpected.remove(source.key)) {
                gaps.put(source, Status.MISSING);
                continue;
            }
            ObservationBlock block = blocks.get(source.key);
            try {
                require(block != null && block.getCoverage().getPlanned() == 1 &&
                    !block.getCoverage().hasPaths(), MALFORMED);
                if (!block.hasPayload()) {
                    gaps.put(source, Status.valueOf(block.getStatus().name()));
                    continue;
                }
                require(block.getStatus() == ExecutionStatus.OK, MALFORMED);
                BoundSample body = Wire.boundSample(block.getPayload().toByteArray());
                require(body.getScanId().equals(grant.getScanId()) && body.getItemId() == source.key, BINDING);
                Object facts = decode(source, body.getSample().toByteArray(), profile);
                int count = facts instanceof MountLayoutFacts ? ((MountLayoutFacts) facts).overlays.size()
                    : facts instanceof PlatformFacts.Posture ? ((PlatformFacts.Posture) facts).services.size() : 0;
                AndroidFullV1.checkGroups(slot, body, count);
                items.put(source, new Item(source, facts, body.getGroupsList(), body.getDomainsList(), body.getSharedList()));
            } catch (Contract.Rejection invalid) {
                if (invalid.reason == LIMIT) throw invalid;
                gaps.put(source, Status.INVALID);
            }
        }
        return new FullBatch(grant.getScanId().toByteArray(), profile, items, gaps, !unexpected.isEmpty());
    }

    private static Object decode(Source source, byte[] sample, Profile profile) {
        switch (source) {
            case PATHS: return FullAdmission.paths(sample, profile.paths);
            case MOUNTS: return MountAdmission.validateLayout(sample, profile.mounts);
            case PROPERTIES: return FullAdmission.properties(sample, profile.properties);
            case ENDPOINTS: return EndpointAdmission.validate(sample, profile.endpoints);
            case APPS: return AppAdmission.validate(sample, profile.apps);
            case MEMORY: return MemoryAdmission.validate(sample);
            case CODE: return RuntimeAdmission.integrity(sample);
            case BEHAVIOR: return RuntimeAdmission.behavior(sample);
            case INSTRUMENT: return RuntimeAdmission.instrument(sample);
            case VIRTUAL: return PlatformAdmission.virtual(sample);
            case POSTURE: return PlatformAdmission.posture(sample);
            case SCREEN: return PlatformAdmission.screen(sample);
            case GUARD: return PlatformAdmission.guard(sample);
            default: throw new Contract.Rejection(PLAN);
        }
    }
}
