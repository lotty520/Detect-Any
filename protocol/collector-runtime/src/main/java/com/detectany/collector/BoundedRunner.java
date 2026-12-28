package com.detectany.collector;

import com.detectany.protocol.v1.ObservationBlock;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Caller waits on one absolute budget. Hung workers keep their permits even after cancellation. */
public final class BoundedRunner implements AutoCloseable {
    public enum State { READY, FAILED, DEPENDENCY, BUSY, TIMEOUT, CANCELLED }
    public static final class Result {
        public final State state;
        private final Round.Value data;
        private Result(State state, Round.Value data) { this.state = state; this.data = data; }
        public byte[] bytes() { return data == null ? null : data.copy(); }
        public List<ObservationBlock> blocks() { return data == null ? null : data.blocks; }
    }
    private final Semaphore waiters = new Semaphore(2);
    private final Map<Round.Lane,ThreadPoolExecutor> pools = new EnumMap<>(Round.Lane.class);
    private final AtomicBoolean closed = new AtomicBoolean();
    public BoundedRunner() {
        for (Round.Lane lane : Round.Lane.values()) {
            int n = lane == Round.Lane.PLATFORM ? 1 : 2;
            pools.put(lane,new ThreadPoolExecutor(n,n,0L,TimeUnit.SECONDS,new ArrayBlockingQueue<>(100),
                task -> { Thread t = new Thread(task,"collector-" + lane); t.setDaemon(true); return t; }));
        }
    }

    public Map<Integer,Result> run(Round round) throws InterruptedException {
        boolean entered = !closed.get() && waiters.tryAcquire();
        Map<Integer,Result> done = new LinkedHashMap<>();
        Map<Integer,FutureTask<Result>> running = new HashMap<>();
        BlockingQueue<Integer> finished = new ArrayBlockingQueue<>(round.slots.size());
        try {
            while (entered && !closed.get() && round.remaining() > 0 && done.size() < round.slots.size()) {
                for (Round.Slot s : round.slots.values()) {
                    int id = s.id();
                    if (done.containsKey(id) || running.containsKey(id) || !done.keySet().containsAll(s.requires)) continue;
                    boolean missing = false;
                    for (int dependency : s.requires) missing |= done.get(dependency).state != State.READY;
                    if (missing) {
                        done.put(id,new Result(State.DEPENDENCY,null));
                        continue;
                    }
                    FutureTask<Result> task = new FutureTask<Result>(() -> new Result(State.READY,round.readValue(id))) {
                        @Override protected void done() { finished.offer(id); }
                    };
                    try {
                        pools.get(s.lane).execute(task);
                        running.put(id,task);
                    } catch (RejectedExecutionException ex) {
                        done.put(id,new Result(State.BUSY,null));
                    }
                }
                if (running.isEmpty()) break;
                Integer id = finished.poll(Math.min(round.remaining(),10000000L),TimeUnit.NANOSECONDS);
                if (id == null) continue;
                if (round.remaining() == 0 || closed.get()) break;
                try {
                    done.put(id,running.remove(id).get());
                } catch (ExecutionException ex) {
                    done.put(id,new Result(State.FAILED,null));
                } catch (CancellationException ex) {
                    done.put(id,new Result(State.CANCELLED,null));
                }
            }
            State end = closed.get() ? State.CANCELLED : entered ? State.TIMEOUT : State.BUSY;
            if (done.size() < round.slots.size()) {
                for (Integer id : round.slots.keySet()) done.putIfAbsent(id,new Result(end,null));
            }
            return Collections.unmodifiableMap(done);
        } finally {
            if (!running.isEmpty()) {
                for (FutureTask<Result> task : running.values()) task.cancel(true);
                for (ThreadPoolExecutor pool : pools.values()) pool.purge();
            }
            if (entered) waiters.release();
            round.close();
        }
    }

    int largest() {
        int count = 0;
        for (ThreadPoolExecutor pool : pools.values()) count += pool.getLargestPoolSize();
        return count;
    }

    @Override public void close() {
        if (closed.compareAndSet(false,true)) for (ThreadPoolExecutor pool : pools.values()) pool.shutdownNow();
    }
}
