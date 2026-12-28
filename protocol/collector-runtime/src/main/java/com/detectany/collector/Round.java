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
        final List<PlanItem> outputs;
        private final Callable<List<ObservationBlock>> observe;
        final int maxBytes;

        public Slot(PlanItem local, Lane lane, int maxBytes, Set<Integer> requires, Callable<byte[]> sample) {
            this(Collections.singletonList(local),lane,maxBytes,requires,Objects.requireNonNull(sample),null);
        }

        /** All outputs of a physical task must be authorized together, before any reader runs. */
        public static Slot blocks(List<PlanItem> items, Lane lane, int maxBytes, Set<Integer> requires,
                                  Callable<List<ObservationBlock>> observe) {
            if (items.isEmpty() || items.size() > 100) throw new IllegalArgumentException("Output count");
            return new Slot(Collections.unmodifiableList(new ArrayList<>(items)),lane,maxBytes,requires,
                null,Objects.requireNonNull(observe));
        }

        private Slot(List<PlanItem> outputs, Lane lane, int maxBytes, Set<Integer> requires,
                     Callable<byte[]> sample, Callable<List<ObservationBlock>> observe) {
            if (maxBytes <= 0 || maxBytes > 4096 || requires.size() > 100) throw new IllegalArgumentException();
            for (PlanItem item : outputs) {
                if (item.getItemId() <= 0 || item.getCapabilityId() <= 0 || item.getTargetSetId() <= 0)
                    throw new IllegalArgumentException("Invalid item");
            }
            this.outputs = outputs;
            this.local = outputs.get(0);
            this.lane = Objects.requireNonNull(lane);
            this.maxBytes = maxBytes;
            this.requires = Collections.unmodifiableSet(new HashSet<>(requires));
            this.sample = sample;
            this.observe = observe;
        }
        int id() { return local.getItemId(); }

        Value capture() throws Exception {
            if (observe == null) {
                byte[] value = sample.call();
                if (value == null || value.length > maxBytes) throw new IllegalArgumentException("Size");
                return new Value(value.clone(), null);
            }
            List<ObservationBlock> values = observe.call();
            if (values.size() != outputs.size()) throw new IllegalArgumentException("Output count");
            List<ObservationBlock> snapshot = new ArrayList<>(outputs.size());
            for (int i = 0; i < outputs.size(); i++) {
                PlanItem p = outputs.get(i);
                ObservationBlock b = values.get(i);
                if (b.getItemId() != p.getItemId() || b.getCapabilityId() != p.getCapabilityId()
                        || b.getCollectorId() != p.getCollectorId()
                        || b.getImplementationVersion() != p.getImplementationVersion()
                        || b.getSchemaId() != p.getSchemaId() || b.getSchemaVersion() != p.getSchemaVersion()
                        || b.getSerializedSize() > maxBytes) throw new IllegalArgumentException("Invalid block");
                snapshot.add(b);
            }
            return new Value(null, Collections.unmodifiableList(snapshot));
        }
    }

    /** Kept private to the runtime. Never expose the owned byte array. */
    static final class Value {
        private final byte[] bytes;
        final List<ObservationBlock> blocks;
        Value(byte[] bytes, List<ObservationBlock> blocks) {
            this.bytes = bytes;
            this.blocks = blocks;
        }
        byte[] copy() { return bytes == null ? null : bytes.clone(); }
    }

    private final LongSupplier clock;
    private final long start, budget;
    final Map<Integer,Slot> slots;
    private final Map<Integer,FutureTask<Value>> reads = new HashMap<>();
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
        for (Slot s : registry) {
            if (allowed.size() + s.outputs.size() > 100) throw new IllegalArgumentException("Too many items");
            for (PlanItem item : s.outputs) {
                if (allowed.put(item.getItemId(),s) != null) throw new IllegalArgumentException("Duplicate slot");
            }
        }
        for (PlanItem p : request) {
            Slot s = allowed.remove(p.getItemId());
            if (s == null || !s.outputs.contains(p)) throw new SecurityException("Unauthorized operation");
            selected.put(s.id(),s);
        }
        for (Slot s : allowed.values()) if (selected.containsKey(s.id()))
            throw new SecurityException("Partially authorized group");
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
        Slot slot = slots.get(id);
        if (slot == null || slot.sample == null) throw new SecurityException("Not a byte slot");
        return readValue(id).copy();
    }

    Value readValue(int id) throws InterruptedException, ExecutionException, TimeoutException {
        FutureTask<Value> task;
        synchronized (this) {
            if (remaining() <= 0) throw new TimeoutException();
            Slot s = slots.get(id);
            if (s == null) throw new SecurityException("Unknown slot");
            task = reads.get(id);
            if (task == null) {
                task = new FutureTask<>(() -> {
                    for (int dependency : s.requires) readValue(dependency);
                    if (remaining() <= 0) throw new TimeoutException();
                    return s.capture();
                });
                reads.put(id,task);
            }
        }
        task.run();
        Value value = task.get(remaining(),TimeUnit.NANOSECONDS);
        if (remaining() <= 0) throw new TimeoutException();
        return value;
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
            for (FutureTask<Value> task : reads.values()) task.cancel(true);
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
