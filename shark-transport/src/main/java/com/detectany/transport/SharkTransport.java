package com.detectany.transport;

import com.detectany.protocol.Limits;
import com.detectany.protocol.Wire;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.net.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import okhttp3.*;
import okio.BufferedSink;

/** Synchronous HTTPS transport. Use one instance per authenticated subject, on worker threads. */
public final class SharkTransport {
    @FunctionalInterface
    public interface Credentials {
        /** Return the current raw bearer token. Never embed a server secret in an app. */
        String current() throws IOException;
    }

    private static final MediaType TYPE = MediaType.get("application/x-protobuf");
    private final HttpUrl origin;
    private final Credentials credentials;
    private final OkHttpClient client;

    /** Supply a trusted DNS name or IP and port, never a full URL from a grant. */
    public SharkTransport(String host, int port, Credentials credentials) {
        origin = new HttpUrl.Builder().scheme("https").host(host).port(port).build();
        this.credentials = Objects.requireNonNull(credentials);
        client = new OkHttpClient.Builder()
            .connectionSpecs(Collections.singletonList(ConnectionSpec.MODERN_TLS))
            .protocols(Collections.singletonList(Protocol.HTTP_1_1))
            .proxy(Proxy.NO_PROXY).followRedirects(false).followSslRedirects(false)
            .retryOnConnectionFailure(false).connectTimeout(2, TimeUnit.SECONDS)
            .readTimeout(3, TimeUnit.SECONDS).writeTimeout(3, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS).build();
    }

    public final class Session {
        private final ByteString id;
        private final PlatformContext platform;
        private final SessionGrant grant;
        private final byte[] frame;
        private final long startedNs;
        private final long budgetMs;

        private Session(SessionRequest request, SessionGrant grant, byte[] frame, long startedNs, long nowMs) {
            this.id = request.getRequestId();
            this.platform = request.getPlatform();
            this.grant = grant;
            this.frame = frame;
            this.startedNs = startedNs;
            budgetMs = Math.min(grant.getDeadlineMs(), expires(grant) - nowMs);
        }

        public ByteString requestId() { return id; }
        public SessionGrant grant() { return grant; }
        public byte[] authorizationFrame() { return frame.clone(); }

        /** Pass this time to the collector. Neither wall-clock rollback nor a slow phone adds time. */
        public long nowMs() throws IOException {
            return expires(grant) - remaining();
        }

        private long remaining() throws IOException {
            return remainingMs(grant, System.currentTimeMillis(), budgetMs,
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNs));
        }

        /** The host may explicitly retry an identical request within its original deadline. */
        public EvaluationResponse submit(ByteString request) throws IOException {
            remaining();
            if (request.isEmpty() || request.size() > Limits.PILOT.frame) throw new IOException("Request length");
            byte[] raw = request.toByteArray();
            Wire.submission(raw, false, Limits.PILOT, id, platform, grant);
            try (Response response = post("evaluations", this, raw)) {
                EvaluationResponse result = Wire.response(read(response), false, Limits.PILOT, id, grant);
                remaining();
                return result;
            }
        }
    }

    private static long expires(SessionGrant grant) {
        return Math.min(grant.getExpiresAtMs(), grant.getIssuedAtMs() + grant.getDeadlineMs());
    }

    static long remainingMs(SessionGrant grant, long now, long budget, long elapsed) throws IOException {
        long anchor = expires(grant) - budget;
        long left = Math.min(expires(grant) - Math.max(now, anchor), budget - elapsed);
        if (anchor < grant.getIssuedAtMs() || elapsed < 0 || left <= 0) throw new IOException("Expired session");
        return left;
    }

    public Session open(SessionRequest request, PlanRef plan, List<PlanItem> items) throws IOException {
        List<PlanItem> expected = new ArrayList<>(items);
        byte[] raw = requestBytes(request);
        Wire.request(raw, false, Limits.PILOT);
        byte[] frame;
        long start, now;
        try (Response reply = post("sessions", null, raw)) {
            start = System.nanoTime();
            if (reply.code() != 200) throw new IOException("HTTP " + reply.code());
            now = sessionTime(reply.headers("X-Shark-Time-Ms"), System.currentTimeMillis());
            frame = read(reply);
        }
        SessionResponse response = Wire.sessionForPlan(frame, Limits.PILOT, request.getRequestId(),
            plan, expected, now);
        if (!response.hasGrant()) throw new IOException("Session denied: " + response.getStatus());
        Session session = new Session(request, response.getGrant(), frame, start, now);
        session.remaining();
        return session;
    }

    static long sessionTime(List<String> values, long local) throws IOException {
        if (values.size() != 1 || !values.get(0).matches("[1-9][0-9]{0,15}"))
            throw new IOException("Invalid server time");
        long server = Long.parseLong(values.get(0));
        if (local <= 0 || server - local > 3000) throw new IOException("Clock mismatch");
        return Math.max(server, local);
    }

    private static byte[] requestBytes(com.google.protobuf.MessageLite request) throws IOException {
        int size = request.getSerializedSize();
        if (size < 1 || size > Limits.PILOT.frame) throw new IOException("Request length");
        return request.toByteArray();
    }

    private static String hex(ByteString id) {
        StringBuilder value = new StringBuilder(32);
        for (byte b : id) value.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        return value.toString();
    }

    /** Explicitly deliver a host-approved v1 envelope. A receipt carries no decision. */
    public void sendCollection(ByteString envelope) throws IOException {
        if (envelope.isEmpty() || envelope.size() > Limits.PILOT.envelope)
            throw new IOException("Envelope length");
        try (Response response = post("collections", null, envelope.toByteArray())) {
            if (response.code() != 204) throw new IOException("Unexpected receipt: HTTP " + response.code());
        }
    }

    private Response post(String endpoint, Session session, byte[] frame) throws IOException {
        String token = credentials.current();
        if (token == null || token.length() > 2048 || !token.matches("[A-Za-z0-9._~+/-]+=*"))
            throw new IOException("Invalid credentials");
        Request.Builder request = new Request.Builder()
            .url(origin.newBuilder().addPathSegment("v1")
                .addPathSegment(endpoint).build())
            .header("Authorization", "Bearer " + token)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-store")
            .post(new RequestBody() {
                @Override public boolean isOneShot() { return true; }
                @Override public MediaType contentType() { return TYPE; }
                @Override public long contentLength() { return frame.length; }
                @Override public void writeTo(BufferedSink out) throws IOException { out.write(frame); }
            });
        if (session != null) request.header("X-Request-Id", hex(session.id));
        Call call = client.newCall(request.build());
        if (session != null) call.timeout().timeout(Math.min(5000L, session.remaining()), TimeUnit.MILLISECONDS);
        return call.execute();
    }

    static byte[] read(Response response) throws IOException {
        if (response.code() != 200) throw new IOException("HTTP " + response.code());
        String length = response.header("Content-Length");
        if (response.headers("Content-Type").size() != 1 ||
                !TYPE.toString().equalsIgnoreCase(response.header("Content-Type")) ||
                response.header("Content-Encoding") != null || response.header("Transfer-Encoding") != null ||
                response.headers("Content-Length").size() != 1 || length == null ||
                !length.matches("[1-9][0-9]{0,4}") || Integer.parseInt(length) > Limits.PILOT.frame ||
                response.body() == null) throw new IOException("Invalid response frame");
        return Wire.readFrame(response.body().byteStream(), Integer.parseInt(length), false, Limits.PILOT);
    }
}
