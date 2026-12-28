package com.detectany.online;

import java.io.IOException;
import java.net.Proxy;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import okhttp3.*;
import okio.BufferedSink;

/** One HTTPS origin, one non-replayable call per submission. */
final class OnlineTransport {
    static final int MAX_SUMMARY_BYTES = 1024;
    enum Delivery { ACCEPTED, REJECTED, UNKNOWN, NOT_SENT }
    private static final MediaType TYPE = MediaType.get("application/x-protobuf");
    private final HttpUrl url;
    private final OkHttpClient client;

    OnlineTransport(String host, int port) {
        this(host, port, new OkHttpClient.Builder());
    }

    OnlineTransport(String host, int port, OkHttpClient.Builder builder) {
        url = new HttpUrl.Builder().scheme("https").host(host).port(port)
            .addPathSegments("v2/collections").build();
        client = builder.connectionSpecs(Collections.singletonList(ConnectionSpec.MODERN_TLS))
            .protocols(Collections.singletonList(Protocol.HTTP_1_1))
            .proxy(Proxy.NO_PROXY).followRedirects(false).followSslRedirects(false)
            .retryOnConnectionFailure(false).connectTimeout(2, TimeUnit.SECONDS)
            .readTimeout(3, TimeUnit.SECONDS).writeTimeout(3, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS).build();
    }

    static boolean valid(String token) {
        return token != null && token.length() <= 2048 && token.matches("[A-Za-z0-9._~+/-]+=*");
    }

    final class Submission {
        private final Call call;
        private boolean started, cancelled;
        private volatile int status;
        private String summary;

        Submission(String token, byte[] frame) {
            if (!valid(token) || frame.length < 1 || frame.length > 16384) throw new IllegalArgumentException();
            RequestBody body = new RequestBody() {
                @Override public boolean isOneShot() { return true; }
                @Override public MediaType contentType() { return TYPE; }
                @Override public long contentLength() { return frame.length; }
                @Override public void writeTo(BufferedSink sink) throws IOException {
                    synchronized (Submission.this) {
                        if (started || cancelled) throw new IOException("Stopped");
                        started = true;
                    }
                    sink.write(frame);
                }
            };
            call = client.newCall(new Request.Builder().url(url).header("Authorization", "Bearer " + token)
                .header("X-Summary-Version", "2").header("Accept-Encoding", "identity")
                .header("Cache-Control", "no-store").post(body).build());
        }

        int httpStatus() { return status; }
        String summary() { return summary; }

        Delivery cancel() {
            synchronized (this) { cancelled = true; }
            call.cancel();
            return uncertain();
        }

        private synchronized Delivery uncertain() {
            return started ? Delivery.UNKNOWN : Delivery.NOT_SENT;
        }

        Delivery execute(long remainingNs) {
            if (remainingNs <= 0) return cancel();
            call.timeout().timeout(Math.min(TimeUnit.SECONDS.toNanos(5), remainingNs), TimeUnit.NANOSECONDS);
            try (Response response = call.execute()) {
                status = response.code();
                switch (status) {
                    case 200:
                        if (response.header("Content-Encoding") != null || response.header("Transfer-Encoding") != null
                                || response.headers("Content-Type").size() != 1
                                || !"application/json".equalsIgnoreCase(response.header("Content-Type"))
                                || response.headers("Content-Length").size() != 1
                                || !response.header("Content-Length", "").matches("[1-9][0-9]{0,3}"))
                            return Delivery.UNKNOWN;
                        int length = Integer.parseInt(response.header("Content-Length"));
                        ResponseBody body = response.body();
                        if (length > MAX_SUMMARY_BYTES || body == null || body.contentLength() != length)
                            return Delivery.UNKNOWN;
                        byte[] bytes = body.source().readByteArray(length);
                        if (!body.source().exhausted()) return Delivery.UNKNOWN;
                        summary = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
                        return Delivery.ACCEPTED;
                    case 400: case 401: case 403: case 404: case 405: case 413: case 415:
                        return Delivery.REJECTED;
                    default: return Delivery.UNKNOWN;
                }
            } catch (IOException e) {
                return uncertain();
            }
        }
    }
}
