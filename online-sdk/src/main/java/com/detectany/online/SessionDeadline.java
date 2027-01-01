package com.detectany.online;

import java.util.concurrent.*;
import static com.detectany.online.CandidateSession.Outcome;

/** The caller owns the deadline. Blocking platform reads may outlive their round. */
final class SessionDeadline {
    private static final Workers L1 = new Workers("online-l1");
    private static final Workers L2 = new Workers("online-l2");
    private static final Workers L3 = new Workers("online-l3");

    private static final class Workers {
        private static final int SIZE = 2;
        final Semaphore slots = new Semaphore(SIZE);
        final ThreadPoolExecutor pool;

        Workers(String name) {
            // Only admitted work can wait for a returning thread. Two blocked readers
            // hold both permits, so no third round can queue behind them.
            pool = new ThreadPoolExecutor(SIZE, SIZE, 10, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(SIZE), task -> {
                    Thread worker = new Thread(task, name);
                    worker.setDaemon(true);
                    return worker;
                });
            pool.allowCoreThreadTimeOut(true);
        }
    }

    private final Workers workers;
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
        var task = new FutureTask<Outcome>(work) {
            boolean finished;

            @Override public void run() {
                try {
                    super.run();
                } finally {
                    // FutureTask.done() can run on the cancelling thread before the
                    // reader exits. Release only here, before publishing completion.
                    workers.slots.release();
                    synchronized (SessionDeadline.this) {
                        finished = true;
                        SessionDeadline.this.notifyAll();
                    }
                }
            }
        };
        if (!workers.slots.tryAcquire()) return Outcome.BUSY;
        try {
            workers.pool.execute(task);
        } catch (RuntimeException | Error failure) {
            workers.slots.release();
            if (failure instanceof RejectedExecutionException) return Outcome.BUSY;
            throw failure;
        }
        try {
            synchronized (this) {
                while (!cancelled && !task.finished) {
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
