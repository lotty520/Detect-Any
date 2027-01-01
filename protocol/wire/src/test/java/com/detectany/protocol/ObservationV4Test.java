package com.detectany.protocol;

import com.detectany.fixture.OnlineSample;
import java.util.*;
import org.junit.Test;
import static com.detectany.protocol.ObservationV4.*;
import static org.junit.Assert.*;

public class ObservationV4Test {
    private final byte[] round = new byte[16];
    private final Row sample = new Row("synthetic", new byte[]{65});

    private Map<Field, Reading> fields(int level) {
        Map<Field, Reading> values = new EnumMap<>(Field.class);
        for (Field field : Field.values()) if (field.firstTier <= level)
            values.put(field, new Reading(State.RESTRICTED, Collections.emptyList()));
        values.put(Field.PROPERTY, new Reading(State.PARTIAL, Collections.singletonList(sample)));
        return values;
    }

    @Test public void challengeBindsTicketRoundAndBaseWithoutCircularProof() {
        String ticket = String.join("", Collections.nCopies(43, "T"));
        Map<Field,Reading> rows = fields(3);
        byte[] expected = challenge(ticket,round,rows);
        assertEquals(32,expected.length);
        rows.remove(Field.ATTESTATION);
        assertArrayEquals(expected,challenge(ticket,round,rows));
        assertFalse(Arrays.equals(expected,challenge(ticket.replace('T','A'),round,rows)));
        byte[] other = round.clone();
        other[0] = 1;
        assertFalse(Arrays.equals(expected,challenge(ticket,other,rows)));
        rows.put(Field.PROPERTY,new Reading(State.COMPLETE,Collections.singletonList(sample)));
        assertFalse(Arrays.equals(expected,challenge(ticket,round,rows)));
        assertThrows(Contract.Rejection.class,() -> challenge(ticket,round,fields(2)));
    }

    @Test public void isolatedTiersAndUnknownInput() {
        for (int tier : new int[]{1,2,3}) {
            byte[] data = encode(tier, round, fields(tier));
            assertArrayEquals(data, encode(tier, round, decode(tier, round, data)));
            assertThrows(Contract.Rejection.class, () -> CollectionDecoder.onlineQuick(data));
            assertThrows(Contract.Rejection.class, () -> CollectionDecoder.onlineFull(data));
            assertThrows(Contract.Rejection.class, () -> decode(tier, round, OnlineSample.frame(false).toByteArray()));
            assertThrows(Contract.Rejection.class, () -> decode(tier % 3 + 1, round, data));
            for (int i : new int[]{0,3,4,6,7,23,24,25,26}) {
                byte[] changed = data.clone();
                changed[i] ^= -1;
                assertThrows(Contract.Rejection.class, () -> decode(tier, round, changed));
            }
            for (int size : new int[]{0, data.length-1, data.length+1, limit(tier)+1})
                assertThrows(Contract.Rejection.class, () -> decode(tier, round, Arrays.copyOf(data, size)));
        }
    }

    @Test public void boundedAndUnambiguous() {
        Map<Field, Reading> values = fields(1);
        for (Reading invalid : Arrays.asList(
                new Reading(State.COMPLETE, Arrays.asList(sample,sample)),
                new Reading(State.UNAVAILABLE, Collections.singletonList(sample)),
                new Reading(State.PARTIAL, Collections.emptyList()),
                new Reading(State.COMPLETE, Collections.singletonList(new Row("x", new byte[]{-1}))),
                new Reading(State.COMPLETE, Collections.singletonList(new Row("x", new byte[4097]))))) {
            values.put(Field.PROPERTY, invalid);
            assertThrows(Contract.Rejection.class, () -> encode(1, round, values));
        }
        List<Row> rows = new ArrayList<>();
        byte[] content = new byte[4096];
        Arrays.fill(content,(byte)65);
        for (int i=0;i<16;i++) rows.add(new Row("k"+i,content));
        values.put(Field.PROPERTY,new Reading(State.COMPLETE,rows));
        assertThrows(Contract.Rejection.class, () -> encode(1, round, values));
        values.put(Field.PROPERTY,new Reading(State.COMPLETE,Collections.emptyList()));
        assertThrows(Contract.Rejection.class, () -> encode(1, round, values));
        values.putAll(fields(1));
        values.put(Field.SIGNING, new Reading(State.COMPLETE, Collections.singletonList(sample)));
        assertThrows(Contract.Rejection.class, () -> encode(1, round, values));
    }
}
