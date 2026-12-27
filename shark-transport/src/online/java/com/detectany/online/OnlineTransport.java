package com.detectany.online;

import java.io.IOException;
import java.net.Proxy;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import okhttp3.*;
import okio.BufferedSink;

/** One HTTPS origin, one non-replayable call per submission. */
final class OnlineTransport {
    enum Delivery { ACCEPTED, REJECTED, UNKNOWN, NOT_SENT }
    private static final MediaType TYPE = MediaType.get("application/x-protobuf");
    private final HttpUrl url;
    private final OkHttpClient client;

    OnlineTransport(String host, int port) {
        this(host, port, new OkHttpClient.Builder());
    }

    OnlineTransport(String host, int port, OkHttpClient.Builder builder) {
        url = new HttpUrl.Builder().scheme("https").host(host).port(port)
            .addPathSegments("v1/collections").build();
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
                .header("Accept-Encoding", "identity").header("Cache-Control", "no-store").post(body).build());
        }

        int httpStatus() { return status; }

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
                    case 204:
                        if (response.header("Content-Encoding") != null || response.header("Transfer-Encoding") != null
                                || response.headers("Content-Length").size() > 1
                                || !"0".equals(response.header("Content-Length", "0"))) return Delivery.UNKNOWN;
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
