package com.detectany.online;

import com.detectany.next.NextFrame;
import com.detectany.sources.*;
import com.detectany.protocol.ObservationV4.*;
import java.io.IOException;
import java.net.Proxy;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import okhttp3.*;
import okio.BufferedSink;

/** Candidate contract. No public raw-frame API, global reader registration or automatic activation. */
final class CandidateSession {
    interface Source extends AutoCloseable {
        default Map<Input,Access> access() { throw new IllegalStateException("No source states"); }
        default SourceFrame.Packet capture(int level, NextFrame.Frame frame,
                                            kotlin.jvm.functions.Function0<Boolean> active) {
            return SourceFrame.INSTANCE.captured(frame, access());
        }
        Reading read(Field field) throws IOException, InterruptedException;
        default MappingSample readMapping() throws IOException, InterruptedException {
            return new MappingSample(read(Field.MAPPING), null);
        }
        default Reading attest(byte[] challenge) throws IOException {
            return new Reading(State.UNCONFIGURED, Collections.emptyList());
        }
        // Must release listeners and interrupt pending reads. Safe during read.
        @Override void close();
    }
    interface Open { Source open(); }
    enum Outcome { DECLINED, CANCELLED, INVALID_FRAME, CREDENTIALS, UNSUPPORTED, REJECTED, ADMITTED, RECEIVED, INVALID_RESULT, TIMEOUT, UNKNOWN, BUSY }

    private final ScanConsent review;
    private final OnlineSdk.Tier tier;
    private final OkHttpClient.Builder builder;
    private OkHttpClient client;
    private final String id;
    private final AtomicBoolean used = new AtomicBoolean();
    private volatile Call pending;
    private volatile OnlineSdk.Result result;
    private final long start;
    private final SessionDeadline deadline;
    private final long[] times = new long[6];
    private volatile boolean submitted;
    private Outcome ticketFailure = Outcome.INVALID_RESULT;
    private long expires;
    private String uploadOffer;
    private int stage;

    private synchronized void mark(int next) {
        long now = (System.nanoTime()-start)/1000;
        while (stage < next) times[++stage] = now;
    }

    OnlineSdk.Result result() { return result; }
    private Source source;
    private boolean stopped;

    CandidateSession(ScanConsent review, OnlineSdk.Tier tier, OkHttpClient.Builder builder) {
        this(review,tier,builder,System.nanoTime());
    }

    CandidateSession(ScanConsent review, long entered) {
        this(review,review.tier,null,entered);
    }

    private CandidateSession(ScanConsent review, OnlineSdk.Tier tier, OkHttpClient.Builder builder, long entered) {
        this.review = review;
        this.tier = tier;
        this.start = entered;
        deadline = new SessionDeadline(start,tier);
        this.builder = builder;
        StringBuilder hex = new StringBuilder();
        for (byte b : review.round()) hex.append(String.format(Locale.ROOT,"%02x",b & 255));
        id = hex.toString();
    }

    private OkHttpClient buildClient() {
        OkHttpClient.Builder http = builder == null ? new OkHttpClient.Builder() : builder;
        return http.cache(null).cookieJar(CookieJar.NO_COOKIES).proxy(Proxy.NO_PROXY)
            .connectionSpecs(Collections.singletonList(ConnectionSpec.MODERN_TLS))
            .protocols(Collections.singletonList(Protocol.HTTP_1_1))
            .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .callTimeout(5, TimeUnit.SECONDS).build();
    }

    private void stop() {
        Source active;
        synchronized (this) {
            stopped = true;
            active = source;
            source = null;
        }
        Call call = pending;
        if (call != null) call.cancel();
        try {
            if (active != null) active.close();
        } finally {
            deadline.cancel();
        }
    }

    private boolean allowed() {
        return review.active("integrity",tier) && !deadline.expired();
    }

    private Request.Builder request(String endpoint) {
        return new Request.Builder().url("https://shark.pvxhome.com/v6/" + endpoint)
            .header("X-Plan",Integer.toString(review.plan)).header("X-Round",id)
            .header("X-Scan-Tier",tier.name()).header("X-Purpose","integrity")
            .header("X-Summary-Version",Integer.toString(SourceFrame.VERSION)).header("Cache-Control","no-store")
            .header("Accept-Encoding","identity");
    }

    private Response execute(Request request, boolean collection) throws IOException {
        Call call = client.newCall(request);
        deadline.constrain(call);
        synchronized (review) {
            if (!allowed()) throw new IOException("Stopped");
            pending = call;
            if (collection) submitted = true;
        }
        return call.execute();
    }

    private String ticket() throws IOException {
        // Even an empty POST can be replayed on 503 with Retry-After: 0.
        try (Response response = execute(request("tickets").post(body(new byte[0], null)).build(),false)) {
            int code = response.code();
            if (code != 200) {
                if (code == 426) ticketFailure = Outcome.UNSUPPORTED;
                else if (code == 401 || code == 403) ticketFailure = Outcome.CREDENTIALS;
                else ticketFailure = Outcome.UNKNOWN;
                return null;
            }
            if (response.body() == null ||
                !response.headers("Content-Type").equals(Collections.singletonList("text/plain")) ||
                !response.headers("Content-Length").equals(Collections.singletonList("43")) ||
                response.header("Content-Encoding") != null || response.header("Transfer-Encoding") != null)
                return null;
            String key;
            try {
                key = response.body().source().readUtf8(43);
            } catch (java.io.EOFException truncated) {
                return null;
            }
            if (!key.matches("[A-Za-z0-9_-]{43}")) return null;
            if (tier != OnlineSdk.Tier.L1) uploadOffer = Upload.offer(response.headers("X-Shark-Upload"));
            return key;
        }
    }

    private RequestBody body(byte[] data, MediaType type) {
        return new RequestBody() {
            private final AtomicBoolean written = new AtomicBoolean();
            @Override public MediaType contentType() { return type; }
            @Override public boolean isOneShot() { return true; }
            @Override public long contentLength() { return data.length; }
            @Override public void writeTo(BufferedSink out) throws IOException {
                if (!written.compareAndSet(false,true) || !allowed()) throw new IOException("Stopped");
                for (int off = 0; off < data.length; off += 16384) {
                    if (!allowed()) throw new IOException("Stopped");
                    out.write(data, off, Math.min(16384, data.length - off));
                }
            }
        };
    }

    OnlineSdk.Receipt runForActivity(android.app.Activity owner) {
        return submit(() -> {
            ForegroundReadings window = tier == OnlineSdk.Tier.L1 ? null : new ForegroundReadings(owner, review);
            PlatformReadings readings = new PlatformReadings(tier, owner.getApplicationContext(), window,
                review.takeEndpoint(), () -> allowed() && System.nanoTime() - expires < 0,
                review.inventoryActive());
            if (window != null) window.start();
            return readings;
        });
    }

    OnlineSdk.Receipt submit(Open factory) {
        Outcome outcome = run(factory);
        if (outcome == Outcome.BUSY || outcome == Outcome.DECLINED) {
            OnlineSdk.Reason reason = outcome == Outcome.BUSY ? OnlineSdk.Reason.BUSY : OnlineSdk.Reason.UNAUTHORIZED;
            return new OnlineSdk.Receipt(OnlineSdk.Delivery.NOT_SENT,reason,null,null,new long[6],0);
        }
        mark(5);
        if (outcome == Outcome.RECEIVED && deadline.expired()) {
            result = null;
            outcome = Outcome.TIMEOUT;
        }
        OnlineSdk.Delivery delivery = submitted ? OnlineSdk.Delivery.UNKNOWN : OnlineSdk.Delivery.NOT_SENT;
        OnlineSdk.Reason reason;
        switch (outcome) {
            case RECEIVED: reason = OnlineSdk.Reason.OK; delivery = OnlineSdk.Delivery.ACCEPTED; break;
            case INVALID_FRAME: reason = OnlineSdk.Reason.INVALID_FRAME; break;
            case CREDENTIALS: reason = OnlineSdk.Reason.CREDENTIALS; break;
            case UNSUPPORTED: reason = OnlineSdk.Reason.UNSUPPORTED; break;
            case REJECTED:
                reason = OnlineSdk.Reason.REJECTED;
                delivery = OnlineSdk.Delivery.REJECTED;
                break;
            case CANCELLED: reason = OnlineSdk.Reason.CANCELLED; break;
            case INVALID_RESULT: case ADMITTED: reason = OnlineSdk.Reason.INVALID_RESULT; break;
            case TIMEOUT: reason = OnlineSdk.Reason.TIMEOUT; break;
            default: reason = OnlineSdk.Reason.TRANSPORT;
        }
        OnlineSdk.Result accepted = outcome == Outcome.RECEIVED ? result : null;
        return new OnlineSdk.Receipt(delivery,reason,accepted,accepted == null ? null : accepted.coverage,times,0);
    }

    Outcome run(Open factory) {
        synchronized (review) {
            if (!used.compareAndSet(false,true) || !review.beginCandidate(tier,this::stop)) {
                return review.active("integrity",tier) ? Outcome.BUSY : Outcome.DECLINED;
            }
        }
        Outcome outcome;
        try {
            outcome = deadline.await(() -> perform(factory));
        } finally {
            review.close();
        }
        if (outcome != Outcome.RECEIVED) result = null;
        return outcome;
    }

    private Outcome perform(Open factory) {
        byte[] frame = null;
        Upload upload = null;
        try {
            if (!allowed()) return Outcome.CANCELLED;
            client = buildClient();
            String key = ticket();
            if (!allowed()) return Outcome.CANCELLED;
            if (key == null) return ticketFailure;
            mark(1);
            expires = System.nanoTime() + OnlineSdk.localBudgetNs(tier);
            deadline.local(expires);
            int level = tier == OnlineSdk.Tier.L1 ? 1 : tier == OnlineSdk.Tier.L2 ? 2 : 3;
            Map<Field, Reading> fields = new EnumMap<>(Field.class);
            if (!allowed()) return Outcome.CANCELLED;
            // Opening a platform reader must not block cancellation on the session lock.
            Source reader = factory.open();
            boolean abandon;
            synchronized (this) {
                abandon = stopped;
                if (!abandon) source = reader;
            }
            if (abandon) {
                reader.close();
                return Outcome.CANCELLED;
            }
            Integer matchedPort = null;
            for (Field field : Field.values()) {
                if (field.firstTier > level) continue;
                if (System.nanoTime()-expires >= 0) return Outcome.TIMEOUT;
                if (!allowed()) return Outcome.CANCELLED;
                try {
                    if (field == Field.ATTESTATION) continue;
                    if (field == Field.MAPPING) {
                        MappingSample sample = reader.readMapping();
                        fields.put(field,sample.getReading());
                        matchedPort = sample.getMatchedPort();
                    } else fields.put(field,reader.read(field));
                } catch (SecurityException restricted) {
                    fields.put(field,new Reading(State.RESTRICTED, Collections.emptyList()));
                } catch (IOException unavailable) {
                    fields.put(field,new Reading(State.UNAVAILABLE, Collections.emptyList()));
                }
            }
            if (!allowed()) return Outcome.CANCELLED;
            if (System.nanoTime()-expires >= 0) return Outcome.TIMEOUT;
            NextFrame.Frame base = new NextFrame.Frame(fields, matchedPort, null);
            SourceFrame.Packet observed = level == 1 ? SourceFrame.INSTANCE.captured(base, Collections.emptyMap())
                : reader.capture(level, base, () -> allowed() && System.nanoTime()-expires < 0);
            if (System.nanoTime()-expires >= 0) return Outcome.TIMEOUT;
            if (!allowed()) return Outcome.CANCELLED;
            if (level == 3) {
                NextFrame.Frame completed = SourceProof.finish(key,review.round(),observed,reader,
                    () -> allowed() && System.nanoTime()-expires < 0);
                observed = new SourceFrame.Packet(completed,observed.getAccess());
            }
            fields = observed.getFrame().getReadings();
            mark(2);
            frame = SourceFrame.INSTANCE.encode(level,review.round(),observed);
            mark(3);
            if (System.nanoTime()-expires >= 0) return Outcome.TIMEOUT;
            if (!allowed()) return Outcome.CANCELLED;
            if (uploadOffer != null) {
                upload = new Upload(frame, deadline.localEnd(), this::allowed, System::nanoTime);
                upload.choose(level, uploadOffer, null);
                if (deadline.expired()) return Outcome.TIMEOUT;
                if (!allowed()) return Outcome.CANCELLED;
            }
            byte[] payload = upload == null ? frame : upload.best;
            MediaType type = MediaType.get(payload == frame ? SourceFrame.TYPE : Upload.TYPE);
            mark(4);
            if (!deadline.transport()) return Outcome.TIMEOUT;
            try (Response response = execute(request("collections").header("Authorization","Bearer " + key)
                    .post(body(payload, type)).build(),true)) {
                if (!allowed()) return Outcome.CANCELLED;
                if (response.code() == 204) return Outcome.ADMITTED;
                if (response.code() == 200) {
                    String json = OnlineTransport.readSummary(response);
                    if (json == null) return Outcome.INVALID_RESULT;
                    OnlineSdk.Result decoded;
                    try {
                        decoded = SummaryDecoder.candidate(json,review.round(),tier,new OnlineSdk.Coverage(fields));
                        if (tier == OnlineSdk.Tier.L3 && fields.get(Field.ATTESTATION).rows.isEmpty()
                                && decoded.proof != OnlineSdk.Proof.UNAVAILABLE) return Outcome.INVALID_RESULT;
                    } catch (IllegalArgumentException invalid) {
                        return Outcome.INVALID_RESULT;
                    }
                    synchronized (review) {
                        if (!allowed()) return Outcome.CANCELLED;
                        result = decoded;
                        return Outcome.RECEIVED;
                    }
                }
                return response.code() >= 400 && response.code() < 500 ? Outcome.REJECTED : Outcome.UNKNOWN;
            }
        } catch (java.util.concurrent.CancellationException cancelled) {
            return deadline.expired() ? Outcome.TIMEOUT : Outcome.CANCELLED;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return Outcome.CANCELLED;
        } catch (com.detectany.protocol.Contract.Rejection invalid) {
            return submitted ? Outcome.INVALID_RESULT : Outcome.INVALID_FRAME;
        } catch (IllegalArgumentException invalid) {
            return submitted ? Outcome.INVALID_RESULT : Outcome.INVALID_FRAME;
        } catch (IOException unavailable) {
            if (!allowed()) return Outcome.CANCELLED;
            if (unavailable instanceof java.io.InterruptedIOException)
                return Outcome.TIMEOUT;
            return Outcome.UNKNOWN;
        } finally {
            if (upload != null) upload.clear();
            if (frame != null) Arrays.fill(frame,(byte)0);
        }
    }
}
