package com.detectany.transport;

import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.Contract;
import com.detectany.protocol.Limits;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.util.Arrays;
import okhttp3.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class SharkTransportTest {
    private static final SessionRequest OPEN = SessionRequest.newBuilder().setMajor(1).setMinor(0)
        .setRequestId(ByteString.copyFrom(new byte[16])).setScenarioId(1)
        .setPlatform(AndroidQuickV1.PLATFORM).build();

    @Test public void rejectsUntrustedOriginsAndHeaderInjection() {
        for (String host : Arrays.asList("http://server", "https://server", "a/b", "user@server", "a?b", "")) {
            assertThrows(IllegalArgumentException.class, () -> new SharkTransport(host, 443, () -> "token"));
        }
        for (String bad : Arrays.asList(null, "token\r\nX: a", "bad token", "", "x".repeat(2049))) {
            var transport = new SharkTransport("127.0.0.1", 443, () -> bad);
            IOException error = assertThrows(IOException.class, () ->
                transport.open(OPEN, AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS));
            assertEquals("Invalid credentials", error.getMessage());
        }
    }

    @Test public void invalidApplicationNeverRequestsCredentials() {
        var transport = new SharkTransport("127.0.0.1", 443, () -> { throw new AssertionError(); });
        assertThrows(Contract.Rejection.class, () -> transport.open(OPEN.toBuilder().clearRequestId().build(),
            AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS));
        assertThrows(IOException.class, () -> transport.open(OPEN.toBuilder()
            .setRequestId(ByteString.copyFrom(new byte[Limits.PILOT.frame])).build(),
            AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS));
    }

    @Test public void authenticatedTimeOnlyMovesForward() throws Exception {
        assertEquals(10200, SharkTransport.sessionTime(Arrays.asList("10200"), 10000));
        assertEquals(13000, SharkTransport.sessionTime(Arrays.asList("13000"), 10000));
        assertEquals(10000, SharkTransport.sessionTime(Arrays.asList("7500"), 10000));
        for (var invalid : Arrays.asList(Arrays.<String>asList(), Arrays.asList("1", "2"),
                Arrays.asList("13001"), Arrays.asList("90071992547409910"), Arrays.asList("-1"))) {
            assertThrows(IOException.class, () -> SharkTransport.sessionTime(invalid, 10000));
        }
    }

    @Test public void bothClocksEnforceDeadline() throws Exception {
        var grant = SessionGrant.newBuilder().setIssuedAtMs(100).setExpiresAtMs(200).setDeadlineMs(80).build();
        assertEquals(1, SharkTransport.remainingMs(grant, 179, 60, 40));
        assertEquals(2, SharkTransport.remainingMs(grant, 101, 60, 58));
        assertEquals(59, SharkTransport.remainingMs(grant, 99, 60, 1));
        assertThrows(IOException.class, () -> SharkTransport.remainingMs(grant, 99, 81, 1));
        assertThrows(IOException.class, () -> SharkTransport.remainingMs(grant, 101, 60, 60));
        assertThrows(IOException.class, () -> SharkTransport.remainingMs(grant, 180, 60, 1));
        assertThrows(IOException.class, () -> SharkTransport.remainingMs(
            grant.toBuilder().setExpiresAtMs(150).build(), 150, 50, 1));
    }

    @Test public void slowDeviceKeepsAuthenticatedTimeThroughSubmission() throws Exception {
        var grant = SessionGrant.newBuilder().setIssuedAtMs(10200).setExpiresAtMs(20200)
            .setDeadlineMs(10000).build();
        long anchor = SharkTransport.sessionTime(Arrays.asList("10201"), 10000);
        long budget = grant.getExpiresAtMs() - anchor;
        assertEquals(9999, SharkTransport.remainingMs(grant, 10000, budget, 0));
        assertEquals(9989, SharkTransport.remainingMs(grant, 10010, budget, 10));
        assertThrows(IOException.class, () -> SharkTransport.remainingMs(grant, 19800, budget, 9999));
    }

    private Response.Builder response() {
        return new Response.Builder().protocol(Protocol.HTTP_1_1).code(200).message("OK")
            .request(new Request.Builder().url("https://127.0.0.1/").build())
            .header("Content-Type", "application/x-protobuf").header("Content-Length", "1")
            .body(ResponseBody.create(new byte[]{1}, null));
    }

    @Test public void rejectInvalidFramesBeforeParsing() throws Exception {
        assertArrayEquals(new byte[]{1}, SharkTransport.read(response().build()));
        for (Response.Builder bad : Arrays.asList(response().code(307), response().code(401),
                response().header("Content-Type", "text/plain"), response().addHeader("Content-Type", "text/plain"),
                response().header("Content-Encoding", "gzip"), response().header("Transfer-Encoding", "chunked"),
                response().removeHeader("Content-Length"), response().addHeader("Content-Length", "1"),
                response().header("Content-Length", "0"), response().header("Content-Length", "00001"),
                response().header("Content-Length", "18433"), response().header("Content-Length", "9999999999"))) {
            assertThrows(IOException.class, () -> SharkTransport.read(bad.build()));
        }
        assertThrows(Contract.Rejection.class, () -> SharkTransport.read(response().header("Content-Length","2").build()));
    }
}
