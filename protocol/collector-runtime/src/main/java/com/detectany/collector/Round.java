package com.detectany.collector;

import com.detectany.protocol.v1.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.LongSupplier;

/** A local registry authorizes each concrete operation, including its dependency set.
 * No target names, class names or callbacks come from the message. */
public final class Round implements AutoCloseable {
    public enum Lane { CPU, IO, PLATFORM }
    public static final class Slot {
        final PlanItem local;
        final Lane lane;
        final Set<Integer> requires;
        final Callable<byte[]> sample;
        final int maxBytes;

        public Slot(PlanItem local, Lane lane, int maxBytes, Set<Integer> requires, Callable<byte[]> sample) {
            if (local.getItemId() <= 0 || local.getCapabilityId() <= 0 || local.getTargetSetId() <= 0
                || maxBytes <= 0 || maxBytes > 4096 || requires.size() > 100) throw new IllegalArgumentException();
            this.local = local;
            this.lane = Objects.requireNonNull(lane);
            this.maxBytes = maxBytes;
            this.requires = Collections.unmodifiableSet(new HashSet<>(requires));
            this.sample = Objects.requireNonNull(sample);
        }
        int id() { return local.getItemId(); }
    }

    private final LongSupplier clock;
    private final long start, budget;
    final Map<Integer,Slot> slots;
    private final Map<Integer,FutureTask<byte[]>> reads = new HashMap<>();
    private final List<Runnable> cleanup = new ArrayList<>();
    private boolean closed;

    public Round(PlanRef authorized, PlanRef received, List<Slot> registry, List<PlanItem> request,
                 LongSupplier clock, long startedNs, long budgetNs) {
        this.clock = clock;
        start = startedNs;
        budget = budgetNs;
        if (budgetNs <= 0 || budgetNs > 60000000000L || !authorized.equals(received)
            || authorized.getPlanId() <= 0 || request.isEmpty() || request.size() > 100 || registry.size() > 100)
            throw new IllegalArgumentException("Invalid plan");
        Map<Integer,Slot> allowed = new HashMap<>(), selected = new LinkedHashMap<>();
        for (Slot s : registry) if (allowed.put(s.id(),s) != null) throw new IllegalArgumentException("Duplicate slot");
        for (PlanItem p : request) {
            Slot s = allowed.get(p.getItemId());
            if (s == null || !s.local.equals(p) || selected.put(s.id(),s) != null)
                throw new SecurityException("Unauthorized operation");
        }
        Map<Integer,Slot> ordered = new LinkedHashMap<>();
        for (Slot s : selected.values()) visit(s,selected,ordered,new HashSet<>());
        slots = Collections.unmodifiableMap(ordered);
    }

    private static void visit(Slot s, Map<Integer,Slot> selected, Map<Integer,Slot> result, Set<Integer> path) {
        if (s == null || !path.add(s.id())) throw new IllegalArgumentException("Invalid dependency");
        if (!result.containsKey(s.id())) {
            for (int before : s.requires) visit(selected.get(before),selected,result,path);
            result.put(s.id(),s);
        }
        path.remove(s.id());
    }

    synchronized long remaining() {
        long elapsed = clock.getAsLong() - start;
        return closed || elapsed < 0 || elapsed >= budget ? 0 : budget - elapsed;
    }

    /** Only one read for this exact slot and round. Independent channels use distinct slots. */
    public byte[] read(int id) throws InterruptedException, ExecutionException, TimeoutException {
        FutureTask<byte[]> task;
        synchronized (this) {
            if (remaining() <= 0) throw new TimeoutException();
            Slot s = slots.get(id);
            if (s == null) throw new SecurityException("Unknown slot");
            task = reads.get(id);
            if (task == null) {
                task = new FutureTask<>(() -> {
                    for (int dependency : s.requires) read(dependency);
                    if (remaining() <= 0) throw new TimeoutException();
                    byte[] value = s.sample.call();
                    if (value == null || value.length > s.maxBytes) throw new IllegalArgumentException("Size");
                    return value.clone();
                });
                reads.put(id,task);
            }
        }
        task.run();
        byte[] value = task.get(remaining(),TimeUnit.NANOSECONDS);
        if (remaining() <= 0) throw new TimeoutException();
        return value.clone();
    }

    public synchronized void onClose(Runnable action) {
        if (closed || cleanup.size() >= 100) throw new IllegalStateException();
        cleanup.add(Objects.requireNonNull(action));
    }

    public synchronized boolean deliver(Runnable callback) {
        if (remaining() <= 0) return false;
        callback.run();
        return true;
    }

    @Override public void close() {
        List<Runnable> actions;
        synchronized (this) {
            if (closed) return;
            closed = true;
            for (FutureTask<byte[]> task : reads.values()) task.cancel(true);
            reads.clear();
            actions = new ArrayList<>(cleanup);
            cleanup.clear();
        }
        RuntimeException failure = null;
        for (Runnable action : actions) {
            try { action.run(); } catch (RuntimeException e) {
                if (failure == null) failure = e;
                else failure.addSuppressed(e);
            }
        }
        if (failure != null) throw failure;
    }
}
