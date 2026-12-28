package com.detectany.protocol;

import com.detectany.protocol.apptrial.AppSample;
import com.detectany.protocol.apptrial.AppState;
import com.detectany.protocol.endpointtrial.EndpointSample;
import com.detectany.protocol.endpointtrial.UnixTable;
import com.detectany.protocol.memorytrial.MemorySample;
import com.detectany.protocol.mounttrial.CaState;
import com.detectany.protocol.mounttrial.Comparison;
import com.detectany.protocol.mounttrial.CompilerFact;
import com.detectany.protocol.mounttrial.MountLayout;
import com.detectany.protocol.mounttrial.OverlayFact;
import com.detectany.protocol.mounttrial.OverlaySource;
import com.detectany.protocol.mounttrial.MountRound;
import com.detectany.protocol.mounttrial.MountSample;
import com.detectany.protocol.mounttrial.PartitionCheck;
import com.detectany.protocol.mounttrial.MountView;
import com.detectany.protocol.mounttrial.Registration;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.platformtrial.FullPaths;
import com.detectany.protocol.platformtrial.FullProperties;
import com.detectany.protocol.platformtrial.VirtualSample;
import com.detectany.protocol.platformtrial.PostureSample;
import com.detectany.protocol.platformtrial.ScreenSample;
import com.detectany.protocol.platformtrial.GuardSample;
import com.detectany.protocol.platformtrial.SyntheticProofSample;
import com.detectany.protocol.runtimetrial.BehaviorSample;
import com.detectany.protocol.runtimetrial.InstrumentSample;
import com.detectany.protocol.runtimetrial.IntegritySample;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.io.InputStream;
import java.util.*;

import static com.detectany.protocol.Contract.Error.*;
import static com.detectany.protocol.Contract.*;

/** Bounded byte entry points. A parsed message is never accepted as a substitute for input bytes. */
public final class Wire {
    private Wire() {}

    public static BoundSample boundSample(byte[] bytes) {
        return Preflight.boundSample().frame("BoundSample", bytes, false, BoundSample.parser());
    }

    public static FullPaths fullPaths(byte[] bytes) {
        FullPaths result = Preflight.platformTrial().frame("FullPaths", bytes, false, FullPaths.parser());
        for (byte value : result.getStates()) {
            int row = value & 255;
            int kind = row & 7;
            require(row < 32 && kind <= 5 && (kind >= 2 || row == kind), MALFORMED);
        }
        return result;
    }

    public static FullProperties fullProperties(byte[] bytes) {
        return fullProperties(bytes, false);
    }

    static FullProperties fullProperties(byte[] bytes, boolean allowAreaCoverage) {
        FullProperties value = Preflight.platformTrial().frame("FullProperties", bytes, false, FullProperties.parser());
        if (value.getVersion() == 1) {
            require(!value.hasAreasAvailable(), MALFORMED);
        } else {
            require(allowAreaCoverage && value.getVersion() == 2, PLAN);
            require(value.hasAreasAvailable() && (value.getAreasAvailable() || value.getAreasCount() == 0), MALFORMED);
        }
        return value;
    }

    public static VirtualSample virtualTrial(byte[] bytes) {
        return Preflight.platformTrial().frame("VirtualSample", bytes, false, VirtualSample.parser());
    }

    public static PostureSample postureTrial(byte[] bytes) {
        return Preflight.platformTrial().frame("PostureSample", bytes, false, PostureSample.parser());
    }

    public static ScreenSample screenTrial(byte[] bytes) {
        return Preflight.platformTrial().frame("ScreenSample", bytes, false, ScreenSample.parser());
    }

    public static GuardSample guardTrial(byte[] bytes) {
        return Preflight.platformTrial().frame("GuardSample", bytes, false, GuardSample.parser());
    }

    public static SyntheticProofSample syntheticProofTrial(byte[] bytes) {
        return Preflight.platformTrial().frame("SyntheticProofSample", bytes, false, SyntheticProofSample.parser());
    }

    public static IntegritySample integrityTrial(byte[] bytes) {
        return Preflight.runtimeTrial().frame("IntegritySample", bytes, false, IntegritySample.parser());
    }

    public static BehaviorSample behaviorTrial(byte[] bytes) {
        return Preflight.runtimeTrial().frame("BehaviorSample", bytes, false, BehaviorSample.parser());
    }

    public static InstrumentSample instrumentTrial(byte[] bytes) {
        return Preflight.runtimeTrial().frame("InstrumentSample", bytes, false, InstrumentSample.parser());
    }

    public static MemorySample memoryTrial(byte[] bytes) {
        return Preflight.memoryTrial().frame("MemorySample", bytes, false, MemorySample.parser());
    }

    public static AppSample appTrial(byte[] bytes) {
        AppSample sample = Preflight.appTrial().frame("AppSample", bytes, false, AppSample.parser());
        require((sample.getState() == AppState.COMPLETE) == (sample.getRelationsCount() > 0), MALFORMED);
        return sample;
    }

    public static EndpointSample endpointTrial(byte[] bytes) {
        EndpointSample sample = Preflight.endpointTrial().frame("EndpointSample", bytes, false, EndpointSample.parser());
        require((sample.getTable() == UnixTable.READ) == (sample.getRelationsCount() > 0), MALFORMED);
        return sample;
    }

    /** A separate offline sample. No v1 envelopes or extension fields are accepted here. */
    public static MountSample mountTrial(byte[] bytes) {
        MountSample sample = Preflight.mountTrial().frame("MountSample", bytes, false, MountSample.parser());
        checkSample(sample);
        return sample;
    }

    private static void checkSample(MountSample sample) {
        MountView view = sample.getView();
        boolean skipped = sample.getRegistration() == Registration.SKIPPED;
        require(sample.hasCount() == (view == MountView.VIEW_COMPLETE), MALFORMED);
        require(view != MountView.VIEW_UNAVAILABLE || skipped, MALFORMED);
        require(!skipped || view == MountView.VIEW_UNAVAILABLE || view == MountView.VIEW_EMPTY, MALFORMED);
    }

    public static MountRound mountRound(byte[] bytes) {
        MountRound round = Preflight.mountRound().frame("MountRound", bytes, false, MountRound.parser());
        checkRound(round);
        return round;
    }

    private static void checkRound(MountRound round) {
        MountSample sample = round.getSample();
        checkSample(sample);
        require(sample.getRegistration() != Registration.SKIPPED || round.getDevicesCount() == 0, MALFORMED);
        require(!round.getDevicesList().contains(Comparison.UNSUPPORTED), MALFORMED);
        require(round.getPartitionsCount() == 0 || sample.getView() == MountView.VIEW_COMPLETE
            || sample.getView() == MountView.VIEW_OVER_LIMIT, MALFORMED);
        int seen = 0;
        for (PartitionCheck entry : round.getPartitionsList()) {
            int bit = 1 << entry.getSlot();
            require((seen & bit) == 0, MALFORMED);
            seen |= bit;
        }
        require(round.getCaState() != CaState.CA_UNCONFIGURED || round.getCaSlotsCount() == 0, MALFORMED);
        int previous = 0;
        for (int slot : round.getCaSlotsList()) {
            require(slot > previous, MALFORMED);
            previous = slot;
        }
    }

    public static MountLayout mountLayout(byte[] bytes) {
        MountLayout layout = Preflight.mountLayout().frame("MountLayout", bytes, false, MountLayout.parser());
        checkRound(layout.getRound());
        MountSample sample = layout.getRound().getSample();
        boolean complete = sample.getView() == MountView.VIEW_COMPLETE || sample.getView() == MountView.VIEW_OVER_LIMIT;
        boolean empty = sample.getView() == MountView.VIEW_EMPTY || sample.getView() == MountView.VIEW_UNAVAILABLE;
        int rows = empty ? 0 : sample.hasCount() ? sample.getCount() : Integer.MAX_VALUE;
        require(layout.getOverlaysCount() <= rows && layout.getCompilersCount() <= rows
            && layout.getSourceCount() <= rows && layout.getDebugCount() <= rows, MALFORMED);
        require(!empty || (!layout.getCaDirectory() && !layout.getEtcDeclared() && !layout.getLayoutPoint()), MALFORMED);
        require(!layout.getPair() || (complete && rows >= 2 && layout.getLayoutPoint()), MALFORMED);
        require(!layout.getOverlayConfirmed() || complete, MALFORMED);
        int legacy = 0;
        for (OverlayFact overlay : layout.getOverlaysList()) {
            if (overlay.getSource() == OverlaySource.LEGACY) legacy++;
        }
        require(legacy <= layout.getSourceCount(), MALFORMED);
        for (CompilerFact compiler : layout.getCompilersList()) {
            require(!compiler.getCorroborated() || complete, MALFORMED);
        }
        return layout;
    }

    /** Read exactly one externally length-delimited frame, without reading into the next frame. */
    public static byte[] readFrame(InputStream source, long length, boolean compressed, Limits limits)
            throws IOException {
        require(!compressed, COMPRESSION);
        require(limits != null && length > 0 && length <= limits.frame, LIMIT);
        byte[] frame = new byte[(int) length];
        for (int position = 0; position < frame.length;) {
            int read = source.read(frame, position, frame.length - position);
            require(read > 0, MALFORMED);
            position += read;
        }
        return frame;
    }

    public static SessionRequest request(byte[] bytes, boolean compressed, Limits limits) {
        SessionRequest m = new Preflight(limits).frame("SessionRequest", bytes, compressed, SessionRequest.parser());
        version(m.getMajor(), m.getMinor());
        return m;
    }

    public static SessionResponse grant(byte[] bytes, boolean compressed, Limits limits, ByteString request,
                                        SessionGrant authorized) {
        SessionResponse s = session(bytes, compressed, limits, request);
        require(!s.hasGrant() || s.getGrant().equals(authorized), BINDING);
        return s;
    }

    /** For a trusted transport only. Pin the plan locally before accepting server-generated IDs. */
    public static SessionResponse sessionForPlan(byte[] bytes, Limits limits, ByteString request,
                                                  PlanRef plan, List<PlanItem> items, long nowMs) {
        SessionResponse s = session(bytes, false, limits, request);
        if (s.hasGrant()) {
            SessionGrant grant = s.getGrant();
            require(grant.getPlan().equals(plan) && grant.getItemsList().equals(items), PLAN);
            require(grant.getIssuedAtMs() <= nowMs && nowMs < grant.getExpiresAtMs()
                && nowMs - grant.getIssuedAtMs() < grant.getDeadlineMs(), BINDING);
        }
        return s;
    }

    private static SessionResponse session(byte[] bytes, boolean compressed, Limits limits, ByteString request) {
        SessionResponse s = new Preflight(limits).frame("SessionResponse", bytes, compressed, SessionResponse.parser());
        Semantics.session(s);
        require(s.getRequestId().equals(request), BINDING);
        return s;
    }

    public static EvaluationResponse response(byte[] bytes, boolean compressed, Limits limits,
                                               ByteString request, SessionGrant authorized) {
        EvaluationResponse r = new Preflight(limits).frame("EvaluationResponse", bytes, compressed, EvaluationResponse.parser());
        Semantics.response(r);
        require(r.getRequestId().equals(request), BINDING);
        if (r.hasCoverage()) {
            require(r.getPlan().equals(authorized.getPlan()) && r.getScanId().equals(authorized.getScanId()), BINDING);
            int required = 0;
            for (PlanItem item : authorized.getItemsList()) if (item.getRequired()) required++;
            require(required == r.getCoverage().getRequiredTotal()
                && r.getCoverage().getOptionalGaps() <= authorized.getItemsCount() - required, BINDING);
        }
        return r;
    }

    public static final class Block {
        public final ObservationBlock header;
        public final PathBatch paths;
        public final PropertyBatch properties;
        private Block(ObservationBlock b, PathBatch paths, PropertyBatch properties) {
            this.header = b.toBuilder().clearPayload().build();
            this.paths = paths;
            this.properties = properties;
        }
    }

    /** Null entries mean that all copies of the item were isolated. */
    public static Map<Integer, Block> submission(byte[] bytes, boolean compressed, Limits limits,
                                                ByteString request, PlatformContext platform, SessionGrant authorized) {
        return submissionWithEnvelope(bytes, compressed, limits, request, platform, authorized).blocks;
    }

    /** Original envelope bytes may contain isolated items. Only blocks supplies decoded observations. */
    public static final class Submission {
        public final ByteString envelope;
        public final Map<Integer, Block> blocks;

        private Submission(ByteString envelope, Map<Integer, Block> blocks) {
            this.envelope = envelope;
            this.blocks = Collections.unmodifiableMap(blocks);
        }
    }

    /** Return both views of the same bounded frame without parsing the request a second time. */
    public static Submission submissionWithEnvelope(byte[] bytes, boolean compressed, Limits limits,
            ByteString request, PlatformContext platform, SessionGrant authorized) {
        Preflight p = new Preflight(limits);
        EvaluationRequest frame = p.frame("EvaluationRequest", bytes, compressed, EvaluationRequest.parser());
        Map<Integer, ObservationBlock> blocks = envelope(p, frame, request, platform, authorized);
        Map<Integer, Block> decoded = new HashMap<>();
        for (Map.Entry<Integer, ObservationBlock> pair : blocks.entrySet()) {
            int id = pair.getKey();
            ObservationBlock b = pair.getValue();
            decoded.put(id, null);
            if (b == null) continue;
            try {
                PathBatch paths = null;
                PropertyBatch properties = null;
                if (b.hasPayload() && b.getSchemaVersion() == 1) {
                    if (b.getSchemaId() == 1) {
                        paths = p.nested("PathBatch", b.getPayload().toByteArray(), 4, PathBatch.parser());
                        require(paths.getRowsCount() > 0, MALFORMED);
                    } else if (b.getSchemaId() == 2) {
                        properties = p.nested("PropertyBatch", b.getPayload().toByteArray(), 4, PropertyBatch.parser());
                        require(properties.getRowsCount() > 0, MALFORMED);
                    }
                }
                decoded.put(id, new Block(b, paths, properties));
            } catch (Rejection ex) {
                if (ex.reason == LIMIT) throw ex;
            }
        }
        return new Submission(frame.getEnvelope(), decoded);
    }

    /** L2 admission only. Payloads are still untrusted until their individual schemas are checked. */
    public static Map<Integer, ObservationBlock> fullBlocks(byte[] bytes, ByteString request, SessionGrant grant) {
        Preflight budget = new Preflight(Limits.PILOT);
        EvaluationRequest frame = budget.frame("EvaluationRequest", bytes, false, EvaluationRequest.parser());
        Map<Integer, ObservationBlock> blocks = envelope(budget, frame, request, AndroidFullV1.PLATFORM, grant);
        for (ObservationBlock block : blocks.values()) {
            if (block != null && block.hasPayload()) budget.reserveFullPayload(block.getPayload().size());
        }
        return blocks;
    }

    private static Map<Integer, ObservationBlock> envelope(Preflight p, EvaluationRequest r,
            ByteString request, PlatformContext platform, SessionGrant authorized) {
        version(r.getMajor(), r.getMinor());
        require(r.getRequestId().equals(request) && r.getSessionId().equals(authorized.getSessionId())
            && r.getChallenge().equals(authorized.getChallenge()), BINDING);
        CollectionEnvelope envelope = p.nested("CollectionEnvelope", r.getEnvelope().toByteArray(), 2,
            CollectionEnvelope.parser());
        version(envelope.getMajor(), envelope.getMinor());
        require(envelope.getScanId().equals(authorized.getScanId()) && envelope.getPlan().equals(authorized.getPlan())
            && envelope.getPlatform().equals(platform), BINDING);
        Map<Integer, PlanItem> items = new HashMap<>();
        for (PlanItem item : authorized.getItemsList()) {
            require(items.put(item.getItemId(), item) == null, PLAN);
        }
        Map<Integer, ObservationBlock> decoded = new HashMap<>();
        for (Map.Entry<Integer, ObservationBlock> pair : p.items(3, ObservationBlock.parser()).entrySet()) {
            int id = pair.getKey();
            ObservationBlock b = pair.getValue();
            PlanItem item = items.get(id);
            decoded.put(id, null);
            if (item == null || b == null) continue;
            try {
                require(item.getCapabilityId() == b.getCapabilityId() && item.getCollectorId() == b.getCollectorId()
                    && item.getImplementationVersion() == b.getImplementationVersion()
                    && item.getSchemaId() == b.getSchemaId() && item.getSchemaVersion() == b.getSchemaVersion(), MALFORMED);
                Semantics.block(b);
                decoded.put(id, b);
            } catch (Rejection ex) {
                if (ex.reason == LIMIT) throw ex;
            }
        }
        return Collections.unmodifiableMap(decoded);
    }
}
