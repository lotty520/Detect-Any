package com.detectany.demo;

import com.detectany.protocol.Limits;
import com.detectany.protocol.Wire;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.util.List;

/** Test transport for a child process started by this host. Never installed in the Android APK. */
final class LocalSharkClient {
    static final class Round {
        final ByteString id;
        final SessionGrant grant;
        final byte[] response;

        Round(ByteString id, SessionGrant grant, byte[] response) {
            this.id = id;
            this.grant = grant;
            this.response = response;
        }

        void checkDeadline() throws IOException {
            long now = System.currentTimeMillis();
            if (now < grant.getIssuedAtMs() || now >= grant.getExpiresAtMs()
                    || now - grant.getIssuedAtMs() >= grant.getDeadlineMs()) throw new IOException("Expired grant");
        }
    }

    private final String origin;
    private final String authorization;

    LocalSharkClient(int port, byte[] token) {
        if (port < 1 || port > 65535 || token.length != 32) throw new IllegalArgumentException();
        this.origin = "http://127.0.0.1:" + port;
        this.authorization = "Bearer " + hex(token);
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) result.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        return result.toString();
    }

    Round open(SessionRequest request, PlanRef expectedPlan, List<PlanItem> expectedItems) throws IOException {
        byte[] bytes = post("/v1/sessions", null, request.toByteArray());
        SessionResponse response = Wire.sessionForPlan(bytes, Limits.PILOT, request.getRequestId(),
            expectedPlan, expectedItems, System.currentTimeMillis());
        if (!response.hasGrant()) throw new IOException("Session denied: " + response.getStatus());
        return new Round(request.getRequestId(), response.getGrant(), bytes);
    }

    EvaluationResponse submit(Round round, byte[] request) throws IOException {
        round.checkDeadline();
        byte[] bytes = post("/v1/evaluations", round.id, request);
        round.checkDeadline();
        return Wire.response(bytes, false, Limits.PILOT, round.id, round.grant);
    }

    private byte[] post(String path, ByteString key, byte[] bytes) throws IOException {
        if (bytes.length == 0 || bytes.length > Limits.PILOT.frame) throw new IOException("Request length");
        HttpURLConnection conn = (HttpURLConnection) new URL(origin + path).openConnection(Proxy.NO_PROXY);
        try {
            conn.setUseCaches(false);
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Authorization", authorization);
            conn.setRequestProperty("Content-Type", "application/x-protobuf");
            conn.setRequestProperty("Accept-Encoding", "identity");
            if (key != null) conn.setRequestProperty("X-Request-Id", hex(key.toByteArray()));
            conn.setFixedLengthStreamingMode(bytes.length);
            conn.setDoOutput(true);
            try (OutputStream out = conn.getOutputStream()) { out.write(bytes); }
            int status = conn.getResponseCode();
            if (status != 200) throw new IOException("HTTP " + status);
            int n = conn.getContentLength();
            if (n < 1 || n > Limits.PILOT.frame || conn.getContentEncoding() != null
                    || conn.getHeaderField("Transfer-Encoding") != null
                    || !"application/x-protobuf".equalsIgnoreCase(conn.getContentType())) {
                throw new IOException("Invalid response frame");
            }
            byte[] result = new byte[n];
            try (DataInputStream in = new DataInputStream(conn.getInputStream())) { in.readFully(result); }
            return result;
        } finally {
            conn.disconnect();
        }
    }
}
