package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import com.google.protobuf.*;
import java.io.ByteArrayOutputStream;
import java.io.ByteArrayInputStream;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.protocol.Contract.Error.*;

public class PreflightTest {
    private final ByteString id = ByteString.copyFrom(new byte[16]);
    private final PlatformContext platform = PlatformContext.newBuilder().setOsId(1).setRuntimeId(1).setSdkBuild(1).build();
    private final PlanRef plan = PlanRef.newBuilder().setPlanId(1).setPlanVersion(1)
        .setConfigVersion(1).setRegistryVersion(1).build();
    private final SessionGrant grant = SessionGrant.newBuilder().setPlan(plan).setScanId(id).setSessionId(id)
        .setChallenge(ByteString.copyFrom(new byte[32])).addItems(item(1)).addItems(item(2)).build();
    private final SessionRequest valid = SessionRequest.newBuilder().setRequestId(id).setPlatform(platform)
        .setScenarioId(1).setMajor(1).setMinor(0).build();

    private static PlanItem item(int n) {
        return PlanItem.newBuilder().setItemId(n).setCollectorId(1).setCapabilityId(1).setImplementationVersion(1)
            .setSchemaId(1).setSchemaVersion(1).build();
    }

    private static ObservationBlock failed(int n) {
        return ObservationBlock.newBuilder().setItemId(n).setCollectorId(1).setCapabilityId(1)
            .setImplementationVersion(1).setSchemaId(1).setSchemaVersion(1).setStatus(ExecutionStatus.FAILED)
            .setReason(Reason.READ_FAILURE).setCoverage(ItemCoverage.newBuilder().setPlanned(1)
                .setProgress(Progress.UNKNOWN)).build();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] bytes : parts) out.write(bytes, 0, bytes.length);
        return out.toByteArray();
    }

    private static byte[] field(int number, byte[] value) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        CodedOutputStream out = CodedOutputStream.newInstance(bytes);
        out.writeByteArray(number, value);
        out.flush();
        return bytes.toByteArray();
    }

    private Map<Integer, Wire.Block> submit(byte[]... blocks) throws Exception {
        byte[] env = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0).setScanId(id)
            .setPlan(plan).setPlatform(platform).build().toByteArray();
        for (byte[] block : blocks) env = concat(env, field(6, block));
        return Wire.submission(EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setSessionId(id).setChallenge(grant.getChallenge()).setEnvelope(ByteString.copyFrom(env))
            .build().toByteArray(), false, Limits.PILOT, id, platform, grant);
    }

    @Test public void duplicateIdentityPrecedesNormalParsing() throws Exception {
        for (int value : new int[]{0, 1}) {
            byte[] other = new byte[16];
            other[0] = (byte)value;
            byte[] data = concat(valid.toByteArray(), field(3, other));
            assertEquals(ByteString.copyFrom(other), SessionRequest.parseFrom(data).getRequestId());
            assertThrows(Contract.Rejection.class, () -> Wire.request(data, false, Limits.PILOT));
        }
        byte[] merged = concat(valid.toByteArray(), field(4, platform.toByteArray()));
        assertThrows(Contract.Rejection.class, () -> Wire.request(merged, false, Limits.PILOT));
        for (int id : new int[]{1, 2}) {
            byte[] ambiguous = concat(failed(1).toByteArray(), new byte[] {8, (byte)id});
            assertThrows(Contract.Rejection.class, () -> submit(ambiguous, failed(2).toByteArray()));
        }
    }

    @Test public void downlinkConsumesTheSameBudgetsAndBindsResponses() throws Exception {
        ErrorDetail error = ErrorDetail.newBuilder().setReason(Reason.AUTHORIZATION).setRetryable(false).build();
        SessionResponse denied = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setStatus(SessionStatus.SESSION_REJECTED).setError(error).build();
        assertEquals(denied, Wire.grant(denied.toByteArray(), false, Limits.PILOT, id, grant));
        byte[] repeated = concat(denied.toByteArray(), field(3, id.toByteArray()));
        assertThrows(Contract.Rejection.class, () -> Wire.grant(repeated, false, Limits.PILOT, id, grant));
        EvaluationResponse rejected = EvaluationResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setStatus(EvaluationStatus.REJECTED).setError(error).build();
        assertEquals(rejected, Wire.response(rejected.toByteArray(), false, Limits.PILOT, id, grant));
        assertThrows(Contract.Rejection.class, () -> Wire.response(rejected.toByteArray(), false,
            Limits.PILOT, ByteString.EMPTY, grant));
        byte[] collision = concat(rejected.toByteArray(), field(3, id.toByteArray()));
        assertThrows(Contract.Rejection.class, () -> Wire.response(collision, false, Limits.PILOT, id, grant));
    }

    @Test public void lengthsWireTypesAndOverflow() {
        byte[] b = valid.toByteArray();
        assertEquals(COMPRESSION, assertThrows(Contract.Rejection.class,
            () -> Wire.request(b, true, Limits.PILOT)).reason);
        for (byte[] bad : new byte[][]{Arrays.copyOf(b,b.length-1), {26, 127}, {8,-1,-1,-1,-1,31},
            {8,-1,-1,-1,-1,-1,-1,-1,-1,-1,2}, {10,1,1}, {0}, {11,12}, {8,-128}}) {
            assertThrows(Contract.Rejection.class, () -> Wire.request(bad, false, Limits.PILOT));
        }
        assertEquals(VERSION, assertThrows(Contract.Rejection.class,
            () -> Wire.request(valid.toBuilder().setMajor(2).build().toByteArray(), false, Limits.PILOT)).reason);
    }

    @Test public void transportCapsBeforeReading() throws Exception {
        byte[] bytes = valid.toByteArray();
        ByteArrayInputStream stream = new ByteArrayInputStream(concat(bytes, new byte[]{1}));
        for (long n : new long[]{-1, 0, Limits.PILOT.frame + 1L, Long.MAX_VALUE}) {
            assertThrows(Contract.Rejection.class, () -> Wire.readFrame(stream, n, false, Limits.PILOT));
        }
        assertEquals(bytes.length + 1, stream.available());
        assertArrayEquals(bytes, Wire.readFrame(stream, bytes.length, false, Limits.PILOT));
        assertEquals(1, stream.available());
        assertThrows(Contract.Rejection.class, () -> Wire.readFrame(stream, 2, false, Limits.PILOT));
    }

    @Test public void exactBudgetAndUnknownContent() throws Exception {
        byte[] extension = field(1000, new byte[12]);
        byte[] bytes = concat(valid.toByteArray(), extension);
        Limits limit = new Limits(bytes.length, 32, 24, 16, 2, 9, 100, 1, extension.length, 1);
        assertEquals(valid, Wire.request(bytes, false, limit));
        assertEquals(LIMIT, assertThrows(Contract.Rejection.class,
            () -> Wire.request(Arrays.copyOf(bytes, bytes.length + 1), false, limit)).reason);
        assertThrows(Contract.Rejection.class, () -> Wire.request(bytes, false,
            new Limits(128, 64, 32, 16, 1, 32, 256, 2, 32, 1)));
        assertThrows(Contract.Rejection.class, () -> Wire.request(bytes, false,
            new Limits(128, 64, 32, 16, 2, 8, 256, 2, 32, 1)));
        assertThrows(Contract.Rejection.class, () -> Wire.request(concat(bytes, extension), false,
            new Limits(128, 64, 32, 16, 2, 32, 256, 1, 32, 1)));
        byte[] large = field(1000, new byte[126]);
        assertEquals(LIMIT, assertThrows(Contract.Rejection.class,
            () -> submit(concat(failed(1).toByteArray(), large), concat(failed(2).toByteArray(), large))).reason);
    }

    @Test public void invalidLocalContentAndDuplicatesStayIsolated() throws Exception {
        byte[] good = failed(2).toByteArray();
        for (byte[] bad : new byte[][]{
            failed(1).toBuilder().setStatusValue(99).build().toByteArray(),
            failed(1).toBuilder().clearReason().build().toByteArray(),
            failed(1).toBuilder().setCapabilityId(7).build().toByteArray(),
            concat(failed(1).toByteArray(), new byte[] {56, 1}),
            failed(1).toBuilder().setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
                .setCoverage(ItemCoverage.newBuilder().setPlanned(1).setAttempted(1).setResolved(1).setProgress(Progress.FINISHED))
                .setPayload(ByteString.copyFrom(new byte[]{10, 127})).build().toByteArray()
        }) {
            Map<Integer, Wire.Block> result = submit(bad, good);
            assertTrue(result.containsKey(1));
            assertNull(result.get(1));
            assertEquals(failed(2), result.get(2).header);
        }
        assertNull(submit(good, good).get(2));
    }
}
