package com.detectany.session;

import com.detectany.evaluation.AndroidQuickEvaluation;
import com.detectany.evaluation.EvaluationProfile;
import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.security.*;
import java.util.*;
import java.util.function.LongSupplier;
import static com.detectany.protocol.v1.EvaluationStatus.*;
import static com.detectany.protocol.Limits.PILOT;

/** Host-only simulated authority. A principal is issued out of band, never decoded from a client. */
public final class MemorySession implements AutoCloseable {
    public enum Proof { NOT_NEEDED, APP_ONLY, REQUIRED_MISSING }
    public record Principal(String subject, String product) {
        public Principal {
            if (subject == null || subject.isEmpty() || product == null || product.isEmpty())
                throw new IllegalArgumentException();
        }
    }
    private static final class Entry {
        final SessionGrant grant;
        final byte[] application;
        final int revision;
        final EvaluationProfile profile;
        byte[] submission;
        EvaluationResponse result;
        Entry(SessionGrant grant, byte[] application, int revision, EvaluationProfile profile) {
            this.profile = profile;
            this.grant = grant;
            this.application = application;
            this.revision = revision;
        }
    }
    private final Map<ByteString,Entry> active = new HashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final Principal owner;
    private final LongSupplier clock;
    private final EvaluationProfile.Proof proof;
    private Map<EvaluationProfile.Scope, EvaluationProfile> profiles;
    private int revision = 1;
    private long highWater;
    private boolean closed, revisionRevoked;

    public MemorySession(Principal owner, LongSupplier clock, Proof proof) {
        this(owner, clock, proof, List.of(AndroidQuickEvaluation.profile()));
    }
    public MemorySession(Principal owner, LongSupplier clock, Proof proof, List<EvaluationProfile> profiles) {
        this.owner = Objects.requireNonNull(owner);
        this.clock = Objects.requireNonNull(clock);
        this.proof = EvaluationProfile.Proof.valueOf(proof.name());
        this.profiles = index(profiles);
    }

    private static Map<EvaluationProfile.Scope, EvaluationProfile> index(List<EvaluationProfile> profiles) {
        Map<EvaluationProfile.Scope, EvaluationProfile> routes = new HashMap<>();
        for (EvaluationProfile profile : profiles) {
            if (routes.put(profile.scope(), profile) != null)
                throw new IllegalArgumentException("Duplicate evaluation scope");
        }
        return Map.copyOf(routes);
    }

    private ByteString id(int size) {
        byte[] bytes = new byte[size];
        random.nextBytes(bytes);
        return ByteString.copyFrom(bytes);
    }
    private static byte[] digest(byte[] value) {
        try { return MessageDigest.getInstance("SHA-256").digest(value); }
        catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    private long now() {
        highWater = Math.max(highWater,clock.getAsLong());
        active.values().removeIf(e -> highWater >= e.grant.getExpiresAtMs());
        return highWater;
    }
    private static ErrorDetail error(Reason reason, boolean retry) {
        return ErrorDetail.newBuilder().setReason(reason).setRetryable(retry).build();
    }

    public synchronized SessionResponse open(Principal who, byte[] raw) {
        if (raw.length > PILOT.frame) throw new IllegalArgumentException("Frame limit");
        byte[] original = raw.clone();
        SessionRequest request = Wire.request(original,false,PILOT);
        ByteString key = request.getRequestId();
        SessionResponse.Builder out = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(key);
        if (closed || !owner.equals(who))
            return out.setStatus(SessionStatus.SESSION_REJECTED).setError(error(Reason.AUTHORIZATION,false)).build();
        long time = now();
        if (time < 1 || time > 9007199254730991L) throw new IllegalStateException("Clock");
        Entry entry = active.get(key);
        byte[] hash = digest(original);
        if (entry != null && !Arrays.equals(hash,entry.application))
            return out.setStatus(SessionStatus.SESSION_CONFLICT).setError(error(Reason.DUPLICATE,false)).build();
        if (entry == null) {
            EvaluationProfile profile = profiles.get(
                new EvaluationProfile.Scope(request.getPlatform(), request.getScenarioId()));
            if (revisionRevoked || profile == null)
                return out.setStatus(SessionStatus.SESSION_REJECTED).setError(error(Reason.AUTHORIZATION,false)).build();
            if (active.size() >= 64)
                return out.setStatus(SessionStatus.SESSION_BUSY).setError(error(Reason.RETRY_LATER,true)).build();
            SessionGrant.Builder grant = SessionGrant.newBuilder().setSessionId(id(16)).setScanId(id(16))
                .setChallenge(id(32)).setIssuedAtMs(time).setExpiresAtMs(time+10000).setDeadlineMs(10000)
                .setPlan(profile.plan()).addAllItems(profile.items());
            entry = new Entry(grant.build(),hash,revision,profile);
            Wire.grant(out.setStatus(SessionStatus.GRANTED).setGrant(entry.grant).build().toByteArray(),
                false, PILOT, key, entry.grant);
            active.put(key,entry);
        }
        return out.setStatus(SessionStatus.GRANTED).setGrant(entry.grant).build();
    }

    static EvaluationResponse failure(ByteString key, EvaluationStatus status, Reason reason, boolean retry) {
        return EvaluationResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(key)
            .setStatus(status).setError(error(reason,retry)).build();
    }

    /** Claim only after admission. Retries compare a digest of the exact bytes, including extensions. */
    public EvaluationResponse submit(Principal who, ByteString key, byte[] data) {
        Entry entry;
        long time;
        synchronized (this) {
            if (closed || !owner.equals(who)) return failure(key,REJECTED,Reason.AUTHORIZATION,false);
            time = now();
            entry = active.get(key);
            if (entry == null) return failure(key,EXPIRED,Reason.CHALLENGE_EXPIRED,false);
        }
        if (data.length > PILOT.frame) return failure(key,INVALID,Reason.INVALID_REQUEST,false);
        byte[] raw = data.clone();
        byte[] hash = digest(raw);
        EvaluationProfile.Prepared prepared;
        try {
            prepared = Objects.requireNonNull(entry.profile.admission().prepare(key,entry.grant,time,proof,raw));
        } catch (Contract.Rejection bad) {
            return failure(key,bad.reason == Contract.Error.VERSION ? UNSUPPORTED_VERSION : INVALID,
                bad.reason == Contract.Error.VERSION ? Reason.INCOMPATIBLE : Reason.INVALID_REQUEST,false);
        }
        synchronized (this) {
            now();
            if (active.get(key) != entry) return failure(key,EXPIRED,Reason.CHALLENGE_EXPIRED,false);
            if (entry.submission != null) {
                if (!Arrays.equals(hash,entry.submission)) return failure(key,CONFLICT,Reason.DUPLICATE,false);
                return entry.result == null ? failure(key,PROCESSING,Reason.RETRY_LATER,true) : entry.result;
            }
            entry.submission = hash;
        }
        EvaluationResponse result;
        try {
            result = Wire.response(prepared.evaluate().toByteArray(),false,PILOT,key,entry.grant);
            if (!result.hasCoverage() || (proof == EvaluationProfile.Proof.REQUIRED_MISSING && result.hasRisk()))
                throw new IllegalStateException("Invalid evaluation output");
        } catch (RuntimeException ex) {
            synchronized (this) { entry.submission = null; }
            throw ex;
        }
        synchronized (this) {
            now();
            if (active.get(key) != entry) return failure(key,EXPIRED,Reason.CHALLENGE_EXPIRED,false);
            entry.result = result;
            return result;
        }
    }

    /** Replace routes atomically. Existing grants retain their exact profile until revoked or expired. */
    public synchronized int publish(List<EvaluationProfile> next) {
        if (closed) throw new IllegalStateException("Closed");
        profiles = index(next);
        return publish();
    }

    public synchronized int publish() {
        if (closed) throw new IllegalStateException("Closed");
        revisionRevoked = false;
        return ++revision;
    }
    public synchronized void revoke(int version) {
        if (version == revision) revisionRevoked = true;
        active.values().removeIf(e -> e.revision == version);
    }
    @Override public synchronized void close() { closed = true; active.clear(); }
}
