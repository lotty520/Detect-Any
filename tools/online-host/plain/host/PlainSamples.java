package com.detectany.online;

import com.detectany.fixture.SyntheticFullSamples;
import com.detectany.protocol.*;
import com.detectany.protocol.endpointtrial.*;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.runtimetrial.InstrumentSample;
import com.detectany.protocol.runtimetrial.Quality;
import com.google.protobuf.ByteString;
import java.io.*;
import java.security.SecureRandom;
import java.util.*;
import static com.detectany.protocol.AndroidFullV1.Slot.*;

/** Generates only artificial inputs. This class is never installed on a device. */
public final class PlainSamples {
    static final SecureRandom RANDOM = new SecureRandom();
    static byte[] frame(boolean positive) throws Exception {
        var guard = SyntheticFullSamples.guard().setSignature(positive ? Baseline.BASELINE_DIFFERENT
            : Baseline.BASELINE_EQUAL).build();
        var rows = SyntheticFullSamples.samples(guard);
        byte[] states = new byte[33];
        Arrays.fill(states, (byte)2);
        rows.put(PATHS, FullPaths.newBuilder().setVersion(1).setStates(ByteString.copyFrom(states)).build().toByteArray());
        rows.put(PROPERTIES, FullProperties.parseFrom(rows.get(PROPERTIES)).toBuilder().setVersion(2)
            .setAreasAvailable(false).addAllPredicates(Collections.nCopies(5,false)).build().toByteArray());
        rows.put(ENDPOINTS, EndpointSample.newBuilder().setVersion(1).setProfile(26)
            .setTable(UnixTable.RESTRICTED).addFiles(FileState.ABSENT).addFiles(FileState.ABSENT).build().toByteArray());
        rows.put(POSTURE, SyntheticFullSamples.posture().setVpn(Reading.READING_NO)
            .setSettingsUnavailable(true).build().toByteArray());
        rows.put(SCREEN, SyntheticFullSamples.screen().setApps(Apps.APPS_UNAVAILABLE).build().toByteArray());
        rows.put(VIRTUAL, SyntheticFullSamples.virtual().setProfile(Profile.PROFILE_SYSTEM)
            .setBasis(Basis.BASIS_USER_FLAGS).setSensors(true).setAccel(true).setTelephony(true).build().toByteArray());
        rows.put(INSTRUMENT, InstrumentSample.parseFrom(rows.get(INSTRUMENT)).toBuilder()
            .setQuality(5,Quality.QUALITY_NOT_PLANNED).build().toByteArray());
        byte[] id = new byte[16];
        RANDOM.nextBytes(id);
        var scan = ByteString.copyFrom(id);
        var frame = new FullProjection(scan);
        for (var slot : AndroidOnlineV2.SLOTS) {
            frame.add(slot, BoundSample.newBuilder().setItemId(slot.item.getItemId()).setScanId(scan)
                .setSample(ByteString.copyFrom(rows.get(slot))).build());
        }
        return frame.finish();
    }

    public static void main(String[] args) throws Exception {
        var out = new DataOutputStream(System.out);
        for (int action; (action=System.in.read()) >= 0;) {
            if (action != 1 && action != 2) throw new IllegalArgumentException();
            var bytes = frame(action == 1);
            var decoded = CollectionDecoder.onlineFull(bytes);
            out.writeInt(bytes.length);
            out.write(bytes);
            out.write(decoded.envelope.getScanId().toByteArray());
            for (var slot : AndroidOnlineV2.SLOTS)
                out.writeByte(FullAvailability.of(decoded.samples.get(slot.item.getItemId())).resolved);
            out.flush();
        }
    }
}
