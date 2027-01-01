package com.detectany.online;

import java.util.concurrent.*;
import static com.detectany.online.CandidateSession.Outcome;

/** The caller owns the deadline. Blocking platform reads may outlive their round. */
final class SessionDeadline {
    private static final ExecutorService L1 = pool("online-l1");
    private static final ExecutorService L2 = pool("online-l2");
    private static final ExecutorService L3 = pool("online-l3");
    // No queue behind a stuck reader. A second worker permits immediate handoff.
    private static ExecutorService pool(String name) {
        return new ThreadPoolExecutor(0, 2, 10, TimeUnit.SECONDS, new SynchronousQueue<>(), task -> {
            Thread worker = new Thread(task, name);
            worker.setDaemon(true);
            return worker;
        });
    }

    private final ExecutorService workers;
    private final long end;
    private long limit;
    private boolean cancelled;

    SessionDeadline(long start, OnlineSdk.Tier tier) {
        workers = tier == OnlineSdk.Tier.L1 ? L1 : tier == OnlineSdk.Tier.L2 ? L2 : L3;
        // L2 has a tighter absolute limit. Other tiers retain both HTTP windows.
        limit = end = start + (tier == OnlineSdk.Tier.L2 ? TimeUnit.MILLISECONDS.toNanos(7500)
            : TimeUnit.SECONDS.toNanos(10) + OnlineSdk.localBudgetNs(tier));
    }

    synchronized long localEnd() { return limit; }
    synchronized boolean expired() { return System.nanoTime() - limit >= 0; }

    synchronized void local(long expires) {
        if (expires - limit < 0) limit = expires;
        notifyAll();
    }

    synchronized boolean transport() {
        if (cancelled || expired()) return false;
        limit = end;
        notifyAll();
        return true;
    }

    synchronized void cancel() {
        cancelled = true;
        notifyAll();
    }

    void constrain(okhttp3.Call call) {
        // Absolute deadline and the client's five-second relative timeout both apply.
        call.timeout().deadlineNanoTime(end);
    }

    Outcome await(Callable<Outcome> work) {
        if (Thread.currentThread().isInterrupted()) return Outcome.CANCELLED;
        if (expired()) return Outcome.TIMEOUT;
        FutureTask<Outcome> task = new FutureTask<Outcome>(work) {
            @Override protected void done() {
                synchronized (SessionDeadline.this) { SessionDeadline.this.notifyAll(); }
            }
        };
        try {
            workers.execute(task);
            synchronized (this) {
                while (!cancelled && !task.isDone()) {
                    long left = limit - System.nanoTime();
                    if (left <= 0) return Outcome.TIMEOUT;
                    TimeUnit.NANOSECONDS.timedWait(this, left);
                }
                if (cancelled) return Outcome.CANCELLED;
                if (expired()) return Outcome.TIMEOUT;
            }
            return task.get();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return Outcome.CANCELLED;
        } catch (RejectedExecutionException busy) {
            return Outcome.BUSY;
        } catch (ExecutionException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof Error) throw (Error) cause;
            if (cause instanceof RuntimeException) throw (RuntimeException) cause;
            throw new IllegalStateException(cause);
        } finally {
            task.cancel(true);
        }
    }
}
