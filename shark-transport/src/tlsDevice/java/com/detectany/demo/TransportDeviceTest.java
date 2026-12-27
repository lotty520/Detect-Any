package com.detectany.demo;

import androidx.test.platform.app.InstrumentationRegistry;
import com.detectany.protocol.AndroidFullV1;
import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.v1.*;
import com.detectany.transport.SharkTransport;
import com.google.protobuf.ByteString;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.Test;
import static org.junit.Assert.*;

/** Only synthetic traffic via an ephemeral adb reverse mapping. No collector code. */
public class TransportDeviceTest {
    private SessionRequest request(int scenario) {
        byte[] id = new byte[16];
        new SecureRandom().nextBytes(id);
        return SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(ByteString.copyFrom(id))
            .setPlatform(AndroidQuickV1.PLATFORM).setScenarioId(scenario).build();
    }

    @Test public void authenticatedSyntheticRound() throws Exception {
        var context = InstrumentationRegistry.getInstrumentation().getContext();
        int port = Integer.parseInt(InstrumentationRegistry.getArguments().getString("port"));
        byte[] token = new byte[64];
        try (var input = new DataInputStream(context.openFileInput("fixture"))) {
            input.readFully(token);
        } finally {
            context.deleteFile("fixture");
        }
        var transport = new SharkTransport("127.0.0.1", port, () -> new String(token, StandardCharsets.US_ASCII));
        var quick = transport.open(request(1), AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS);
        var frame = SyntheticQuick.partialQuick(quick.requestId(), quick.grant()).toByteString();
        var result = quick.submit(frame);
        assertEquals(EvaluationStatus.EVALUATION_PARTIAL, result.getStatus());
        assertFalse(result.getRisk().hasRating());
        assertEquals(result, quick.submit(frame));
        var full = transport.open(request(AndroidFullV1.SCENARIO), AndroidFullV1.plan(47), AndroidFullV1.ITEMS);
        assertEquals(AndroidFullV1.ITEMS, full.grant().getItemsList());
        java.util.Arrays.fill(token, (byte) 'x');
        try {
            quick.submit(frame);
            fail("A revoked credential must not return the cached response");
        } catch (IOException error) {
            assertEquals("HTTP 401", error.getMessage());
        }
    }
}
