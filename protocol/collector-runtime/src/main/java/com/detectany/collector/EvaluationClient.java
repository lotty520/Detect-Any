package com.detectany.collector;

import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.*;
import static com.detectany.protocol.v1.EvaluationStatus.*;

/** In-process prototype. Transport must honor the supplied remaining duration. */
public final class EvaluationClient implements AutoCloseable {
    public interface Transport {
        byte[] exchange(byte[] original, long remainingMs) throws IOException, InterruptedException;
    }
    public final class Call {
        private final ByteString request;
        private final Consumer<EvaluationResponse> callback;
        private Future<?> worker, expiry;
        private volatile Thread current;
        private boolean done;
        private Call(ByteString request, Consumer<EvaluationResponse> callback) {
            this.request = request;
            this.callback = callback;
        }
        private boolean finish(EvaluationResponse reply) {
            synchronized (EvaluationClient.this) {
                if (done) return false;
                done = true;
                active.remove(this);
                if (expiry != null) expiry.cancel(false);
                if (worker != null && current != Thread.currentThread()) worker.cancel(true);
            }
            callback.accept(reply);
            return true;
        }
        private boolean end(EvaluationStatus status, Reason reason) {
            return finish(EvaluationResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
                .setStatus(status).setError(ErrorDetail.newBuilder().setRetryable(false).setReason(reason)).build());
        }
        public boolean cancel() { return end(CANCELLED,Reason.RESTRICTED); }
        private void exchange(Transport transport, byte[] original, SessionGrant grant, long deadline) {
            current = Thread.currentThread();
            try {
                for (int attempt = 0; attempt < 3; attempt++) {
                    long left = deadline - System.nanoTime();
                    if (left <= 0) break;
                    synchronized (EvaluationClient.this) { if (done) return; }
                    long pause = 10L << attempt;
                    try {
                        byte[] bytes = transport.exchange(original.clone(), Math.max(1,TimeUnit.NANOSECONDS.toMillis(left)));
                        if (bytes == null) throw new IOException();
                        EvaluationResponse r = Wire.response(bytes,false,Limits.PILOT,request,grant);
                        if (deadline - System.nanoTime() <= 0) break;
                        if (r.getStatus() != PROCESSING && (!r.getError().getRetryable() || attempt == 2)) {
                            finish(r);
                            return;
                        }
                        if (r.getError().hasRetryAfterMs()) pause = Math.max(pause,r.getError().getRetryAfterMs());
                    } catch (IOException unavailable) {
                        if (attempt == 2) { end(UNAVAILABLE,Reason.RETRY_LATER); return; }
                    }
                    if (attempt == 2 || TimeUnit.MILLISECONDS.toNanos(pause) >= deadline-System.nanoTime()) break;
                    Thread.sleep(pause);
                }
                end(EVALUATION_TIMEOUT,Reason.DEADLINE);
            } catch (InterruptedException cancelled) {
                Thread.currentThread().interrupt();
                cancel();
            } catch (Contract.Rejection invalid) {
                if (invalid.reason == Contract.Error.VERSION) end(UNSUPPORTED_VERSION,Reason.INCOMPATIBLE);
                else end(INVALID,Reason.INVALID_REQUEST);
            } catch (RuntimeException unexpected) {
                end(INVALID,Reason.INVALID_REQUEST);
                throw unexpected;
            } finally {
                current = null;
                Arrays.fill(original,(byte)0);
            }
        }
    }

    private final Set<Call> active = new HashSet<>();
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1);
    private final ThreadPoolExecutor workers = new ThreadPoolExecutor(2,2,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(4));
    private boolean closed;
    public EvaluationClient() { timer.setRemoveOnCancelPolicy(true); }

    public Call start(ByteString key, SessionGrant grant, byte[] submission, long remainingMs,
                      Transport transport, Consumer<EvaluationResponse> callback) {
        long start = System.nanoTime();
        Call call = new Call(key,Objects.requireNonNull(callback));
        if (submission.length == 0 || submission.length > Limits.PILOT.frame || key.size() != 16) {
            call.end(INVALID,Reason.INVALID_REQUEST);
            return call;
        }
        long ms = Math.min(remainingMs,Math.min(60000L,grant.getDeadlineMs()));
        if (ms <= 0) { call.end(EVALUATION_TIMEOUT,Reason.DEADLINE); return call; }
        long deadline = start+TimeUnit.MILLISECONDS.toNanos(ms);
        boolean stopped;
        synchronized (this) {
            stopped = closed;
            if (!closed && active.size() < 6) {
                active.add(call);
                byte[] owned = submission.clone();
                try {
                    call.worker = workers.submit(() -> call.exchange(transport,owned,grant,deadline));
                    call.expiry = timer.schedule(() -> call.end(EVALUATION_TIMEOUT,Reason.DEADLINE),
                        Math.max(0,deadline-System.nanoTime()),TimeUnit.NANOSECONDS);
                    return call;
                } catch (RejectedExecutionException full) { active.remove(call); }
            }
        }
        if (stopped) call.cancel();
        else call.end(BUSY,Reason.RETRY_LATER);
        return call;
    }

    @Override public void close() {
        List<Call> calls;
        synchronized (this) {
            closed = true;
            calls = new ArrayList<>(active);
        }
        try { for (Call call : calls) call.cancel(); }
        finally { workers.shutdownNow(); timer.shutdownNow(); }
    }
}
