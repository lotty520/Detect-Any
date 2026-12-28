package com.detectany.online;

import com.detectany.protocol.CollectionDecoder;
import com.detectany.protocol.Contract;
import com.detectany.protocol.FullAvailability;
import com.detectany.protocol.v1.*;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** One explicit, authorized collection at a time. No local decision, persistent queue or retry. */
public final class OnlineSdk implements AutoCloseable {
    public enum Tier { L1, L2 }
    public enum Decision { DECIDED, NO_DECISION }
    public enum PolicyCoverage { COMPLETE, LIMITED, INCOMPLETE }
    public enum Rating { LOW, MEDIUM, HIGH }
    /** Stable Detect-Any categories. Presence alone does not imply a conclusive finding. */
    public enum RiskCategory {
        ROOT_KERNEL, ROOT_USERSPACE, HOOK, ZYGISK,
        ATTESTATION_SPOOF, REPACKAGED, ANTI_DETECT_PRESENT, INSTRUMENTATION,
        VIRTUAL_ENV, EMULATOR, NETWORK_MITM, AUTOMATION,
        SPEED_HACK, GPS_SPOOF, CAMERA_SPOOF, DEVICE_SPOOF,
        SIM_ANOMALY, SCREEN_SHARE, REMOTE_CONTROL, OVERLAY_INJECTION
    }
    public enum Delivery { NOT_SENT, REJECTED, UNKNOWN, ACCEPTED }
    public enum Reason {
        OK, UNAUTHORIZED, CREDENTIALS, UNSUPPORTED, BUSY, CLOSED, CANCELLED, TIMEOUT,
        UNAVAILABLE, INVALID_FRAME, REJECTED, TRANSPORT, INVALID_RESULT
    }
    public interface Authorization { boolean allowed(String purpose, Tier tier); }
    public interface Credentials { String current(String purpose, Tier tier) throws IOException; }
    public interface Callback { void completed(Receipt receipt); }
    public interface CancelHandle { void cancel(); }
    interface Reader extends AutoCloseable {
        byte[] collect(long startNs, long budgetNs) throws InterruptedException;
        @Override void close();
    }

    public static final class Coverage {
        public final int planned, configured, attempted, complete, partial, restricted, unavailable, unconfigured;

        private Coverage(CollectionDecoder.Decoded verified, Tier tier) {
            CollectionEnvelope envelope = verified.envelope;
            int ok = 0, some = 0, denied = 0, missing = 0, failed = 0, tried = 0;
            for (ObservationBlock b : envelope.getBlocksList()) {
                if (b.getCoverage().getAttempted() > 0) tried++;
                ExecutionStatus status = b.getStatus();
                if (tier == Tier.L2 && b.hasPayload())
                    status = FullAvailability.of(verified.samples.get(b.getItemId())).status;
                switch (status) {
                    case OK: ok++; break;
                    case PARTIAL: some++; break;
                    case PERMISSION_DENIED: case UNSUPPORTED: denied++; break;
                    case NOT_CONFIGURED: missing++; break;
                    default: failed++;
                }
            }
            planned = envelope.getBlocksCount();
            configured = planned - missing;
            attempted = tried;
            complete = ok;
            partial = some;
            restricted = denied;
            unavailable = failed;
            unconfigured = missing;
        }
    }

    public static final class Risk {
        public final int score;
        public final boolean conclusive;
        /** Null when the server could not assign a rating. */
        public final Rating rating;
        /** Unique categories ordered by name, empty when no evidence matched. */
        public final List<RiskCategory> categories;

        Risk(int score, boolean conclusive, Rating rating, List<RiskCategory> categories) {
            this.score = score;
            this.conclusive = conclusive;
            this.rating = rating;
            this.categories = Collections.unmodifiableList(new ArrayList<>(categories));
        }
    }

    /** A projection of the same decision delivered to the server-side business callback. */
    public static final class Result {
        public final int outputVersion = 2;
        public final String scanId;
        public final Tier tier;
        public final Decision decision;
        public final PolicyCoverage policyCoverage;
        public final Coverage coverage;
        /** Absent for NO_DECISION. A real zero is preserved. */
        public final Risk risk;

        Result(String scanId, Tier tier, Decision decision, PolicyCoverage policyCoverage,
               Coverage coverage, Risk risk) {
            this.scanId = scanId;
            this.tier = tier;
            this.decision = decision;
            this.policyCoverage = policyCoverage;
            this.coverage = coverage;
            this.risk = risk;
        }
    }

    public static final class Receipt {
        public final Delivery delivery;
        public final Reason reason;
        /** Present exactly when delivery is ACCEPTED. */
        public final Result result;
        /** Absent before an admitted collection. No frame, token or per-target information. */
        public final Coverage coverage;
        public final long preflightUs, collectUs, encodeUs, prepareUs, transportUs, totalUs, callbackQueueUs;

        Receipt(Delivery delivery, Reason reason, Result result, Coverage coverage, long[] times, long queuedUs) {
            this.delivery = delivery;
            this.reason = reason;
            this.result = result;
            this.coverage = coverage;
            preflightUs = times[1];
            collectUs = times[2] - times[1];
            encodeUs = times[3] - times[2];
            prepareUs = times[4] - times[3];
            transportUs = times[5] - times[4];
            totalUs = times[5];
            callbackQueueUs = queuedUs;
        }
    }

    private final String purpose;
    private final Authorization authorization;
    private final Credentials credentials;
    private final Executor callbacks;
    private final OnlineTransport transport;
    private final Reader reader;
    private final FullRead full;
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(1));
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1);
    private final Object lock = new Object();
    private boolean closed;
    private Attempt current;

    public OnlineSdk(String host, int port, String purpose, Authorization authorization,
                     Credentials credentials, Executor callbacks) {
        this(new OnlineTransport(host, port), purpose, authorization, credentials, callbacks, new AndroidQuick());
    }

    OnlineSdk(OnlineTransport transport, String purpose, Authorization authorization,
              Credentials credentials, Executor callbacks, Reader reader) {
        this(transport,purpose,authorization,credentials,callbacks,reader,null);
    }

    // Full plans must be bound by a trusted host. The public L1 constructor never enables them.
    OnlineSdk(OnlineTransport transport, String purpose, Authorization authorization,
              Credentials credentials, Executor callbacks, Reader reader, FullRead full) {
        if (purpose == null || !purpose.matches("[a-zA-Z0-9._-]{1,64}")) throw new IllegalArgumentException("Purpose");
        this.purpose = purpose;
        this.transport = transport;
        this.authorization = Objects.requireNonNull(authorization);
        this.credentials = Objects.requireNonNull(credentials);
        this.callbacks = Objects.requireNonNull(callbacks);
        this.reader = Objects.requireNonNull(reader);
        this.full = full;
        timer.setRemoveOnCancelPolicy(true);
    }

    public CancelHandle collectAndSubmit(Tier tier, Callback callback) {
        Attempt attempt = new Attempt(tier, Objects.requireNonNull(callback));
        Reason refusal;
        synchronized (lock) {
            if (closed) refusal = Reason.CLOSED;
            else if (tier != Tier.L1 && (tier != Tier.L2 || full == null)) refusal = Reason.UNSUPPORTED;
            else if (current != null) refusal = Reason.BUSY;
            else {
                current = attempt;
                attempt.alarm = timer.schedule(attempt::localDeadline,
                    attempt.localNs - attempt.elapsed(), TimeUnit.NANOSECONDS);
                try {
                    attempt.task = worker.submit(attempt);
                    return attempt;
                } catch (RejectedExecutionException saturated) {
                    refusal = Reason.BUSY;
                }
            }
        }
        attempt.stop(refusal);
        return attempt;
    }

    private final class Attempt implements Runnable, CancelHandle {
        final long start = System.nanoTime();
        final long[] times = new long[6];
        final Tier tier;
        final long localNs, totalNs;
        int stage;
        Callback callback;
        Future<?> task, alarm;
        Coverage coverage;
        OnlineTransport.Submission sending;

        Attempt(Tier tier, Callback callback) {
            this.tier = tier;
            localNs = TimeUnit.MILLISECONDS.toNanos(tier == Tier.L2 ? 2500 : 500);
            totalNs = localNs + TimeUnit.SECONDS.toNanos(5);
            this.callback = callback;
        }

        long elapsed() { return System.nanoTime() - start; }

        private void localDeadline() {
            synchronized (lock) {
                if (sending != null) return;
            }
            stop(Reason.TIMEOUT);
        }

        private boolean advance(int next) {
            synchronized (lock) {
                if (callback == null || closed || elapsed() >= localNs) return false;
                times[stage = next] = elapsed() / 1000;
                return true;
            }
        }

        @Override public void run() {
            try {
                if (!authorization.allowed(purpose, tier)) { stop(Reason.UNAUTHORIZED); return; }
                String token = credentials.current(purpose, tier);
                if (!OnlineTransport.valid(token)) { stop(Reason.CREDENTIALS); return; }
                if (!advance(1)) { stop(Reason.TIMEOUT); return; }
                byte[] bytes = tier == Tier.L1 ? reader.collect(start, localNs) : full.collect(start, localNs);
                if (!advance(2)) { stop(Reason.TIMEOUT); return; }
                CollectionDecoder.Decoded verified = tier == Tier.L1
                    ? CollectionDecoder.onlineQuick(bytes) : CollectionDecoder.onlineFull(bytes);
                // Send only the freshly built, checked, plan-ordered representation.
                byte[] frame = verified.envelope.toByteArray();
                if (!advance(3)) { stop(Reason.TIMEOUT); return; }
                synchronized (lock) {
                    if (callback == null) return;
                    coverage = new Coverage(verified, tier);
                }
                if (!authorization.allowed(purpose, tier)) { stop(Reason.UNAUTHORIZED); return; }
                OnlineTransport.Submission submission = transport.new Submission(token, frame);
                synchronized (lock) {
                    if (callback == null || closed) return;
                    if (elapsed() < localNs) {
                        alarm.cancel(false);
                        sending = submission;
                        times[stage = 4] = elapsed() / 1000;
                        alarm = timer.schedule(() -> stop(Reason.TIMEOUT), totalNs - elapsed(), TimeUnit.NANOSECONDS);
                    } else return; // The local alarm owns termination.
                }
                OnlineTransport.Delivery result = submission.execute(totalNs - elapsed());
                Delivery delivery = Delivery.valueOf(result.name());
                if (delivery == Delivery.ACCEPTED) {
                    Result summary;
                    try {
                        summary = SummaryDecoder.decode(submission.summary(),
                            verified.envelope.getScanId().toByteArray(), tier, coverage);
                    } catch (IllegalArgumentException invalid) {
                        finish(Delivery.UNKNOWN, Reason.INVALID_RESULT, null);
                        return;
                    }
                    finish(delivery, Reason.OK, summary);
                } else {
                    finish(delivery, delivery == Delivery.REJECTED ? Reason.REJECTED : Reason.TRANSPORT, null);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                stop(Reason.CANCELLED);
            } catch (IOException e) {
                stop(Reason.CREDENTIALS);
            } catch (Contract.Rejection e) {
                stop(Reason.INVALID_FRAME);
            } catch (RuntimeException | LinkageError e) {
                stop(Reason.UNAVAILABLE);
            }
        }

        @Override public void cancel() { stop(Reason.CANCELLED); }
        void stop(Reason reason) { finish(null, reason, null); }

        void finish(Delivery delivery, Reason reason, Result result) {
            Callback target;
            long end;
            synchronized (lock) {
                if (callback == null) return;
                end = elapsed();
                if ((sending == null && current == this && end >= localNs) || end >= totalNs) {
                    reason = Reason.TIMEOUT;
                    delivery = null;
                }
                if (delivery == null) {
                    delivery = sending == null ? Delivery.NOT_SENT : Delivery.valueOf(sending.cancel().name());
                    if (task != null &&
                            (reason == Reason.TIMEOUT || reason == Reason.CLOSED || reason == Reason.CANCELLED))
                        task.cancel(true);
                }
                if (alarm != null) alarm.cancel(false);
                while (stage < 5) times[++stage] = end / 1000;
                target = callback;
                callback = null;
                sending = null;
                task = alarm = null;
                if (current == this) current = null;
            }
            dispatch(target, delivery, reason, delivery == Delivery.ACCEPTED ? result : null, end);
        }

        private void dispatch(Callback target, Delivery delivery, Reason reason, Result result, long end) {
            AtomicBoolean once = new AtomicBoolean();
            Runnable notify = () -> {
                if (once.compareAndSet(false, true)) target.completed(new Receipt(delivery, reason, result,
                    coverage, times, (elapsed() - end) / 1000));
            };
            try { callbacks.execute(notify); }
            catch (RejectedExecutionException rejected) { notify.run(); }
        }
    }

    @Override public void close() {
        Attempt active;
        synchronized (lock) {
            if (closed) return;
            closed = true;
            active = current;
        }
        try {
            if (active != null) active.stop(Reason.CLOSED);
        } finally {
            timer.shutdownNow();
            worker.shutdownNow();
            try { reader.close(); }
            finally { if (full != null) full.close(); }
        }
    }
}
