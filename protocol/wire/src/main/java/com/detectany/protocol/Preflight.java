package com.detectany.protocol;

import com.detectany.protocol.Contract.Rejection;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Parser;
import java.io.*;
import java.util.*;

import static com.detectany.protocol.Contract.Error.*;
import static com.detectany.protocol.Contract.require;

/** One budget per frame. Scan before parsing to retain duplicate and length information. */
final class Preflight {
    private static final class Field {
        final String name, type;
        final int number, count;
        final boolean repeated, required, message, scalar;
        final long min, max;
        Field(String[] p, Set<String> messages) {
            number = Integer.parseInt(p[1]);
            name = p[2];
            type = p[3];
            message = messages.contains(type);
            scalar = !message && !type.equals("bytes");
            repeated = p[4].equals("*");
            required = p[4].equals("!");
            count = Integer.parseInt(p[5]);
            min = Long.parseLong(p[6]);
            max = Long.parseLong(p[7]);
        }

        void check(long value) {
            require(value >= min && value <= max, MALFORMED);
        }
    }

    // Indices come only from the bundled policy, never from a wire tag.
    private static final class Schema {
        final Field[] fields;
        Schema(List<String[]> policy, Set<String> messages) {
            Field[] parsed = new Field[policy.size()];
            int max = 0;
            for (int i = 0; i < parsed.length; i++) {
                parsed[i] = new Field(policy.get(i), messages);
                max = Math.max(max, parsed[i].number);
            }
            fields = new Field[max + 1];
            for (Field f : parsed) fields[f.number] = f;
        }
    }

    private static final Map<String, Schema> TYPES = load("/detectany/v1.fields");

    private static Map<String, Schema> load(String resource) {
        Map<String, List<String[]>> types = new HashMap<>();
        InputStream stream = Preflight.class.getResourceAsStream(resource);
        if (stream == null) throw new IllegalStateException("Missing protocol policy");
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, "US-ASCII"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith("#") || line.startsWith("enum ")) continue;
                String[] parts = line.split(" ");
                types.computeIfAbsent(parts[0], k -> new ArrayList<>()).add(parts);
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Unreadable protocol policy", ex);
        }
        Map<String, Schema> schemas = new HashMap<>();
        // Resolve forward references once, after all message names are known.
        types.forEach((name, fields) -> schemas.put(name, new Schema(fields, types.keySet())));
        return schemas;
    }

    private static final class Cursor {
        final byte[] bytes;
        final int end;
        int pos;
        Cursor(byte[] bytes, int start, int end) {
            this.bytes = bytes;
            this.pos = start;
            this.end = end;
        }

        long varint() {
            long value = 0;
            for (int shift = 0; shift <= 63; shift += 7) {
                require(pos < end, MALFORMED);
                int b = bytes[pos++] & 255;
                if (shift == 63) require(b <= 1, MALFORMED);
                value |= (long) (b & 127) << shift;
                if (b < 128) return value;
            }
            throw new Rejection(MALFORMED);
        }

        int tag() {
            long key = varint();
            require(key >= 8 && key <= 0xffffffffL, MALFORMED);
            return (int) key;
        }

        Cursor slice(long size) {
            require(size >= 0 && size <= end - pos, MALFORMED);
            int start = pos;
            pos += (int) size;
            return new Cursor(bytes, start, pos);
        }

        void skip(int wire) {
            switch (wire) {
                case 0: varint(); break;
                case 1: slice(8); break;
                case 2: slice(varint()); break;
                case 5: slice(4); break;
                default: throw new Rejection(MALFORMED);
            }
        }
    }

    private final Limits limits;
    private final Map<String, Schema> types;
    private final int[][] counts;
    private final Buffer[] buffers;
    private int fields, decoded, unknowns, unknownBytes, refs;
    private final List<Cursor> blocks = new ArrayList<>();

    Preflight(Limits limits) {
        this(limits, TYPES);
    }

    private static final class PlatformPolicy {
        static final Map<String, Schema> TYPES = load("/detectany/platform-trial.fields");
        static final Limits LIMITS = new Limits(512, 512, 512, 512, 2, 256, 1024, 0, 0, 0);
    }

    // The opaque wrapper and its sample use disjoint tag/packed-value bytes.
    // Reserve one field per byte and one traversal per level (wrapper + at most 3 sample levels).
    void reserveFullPayload(int size) {
        require(size <= limits.fields - fields && size <= (limits.decoded - decoded) / 4, LIMIT);
        fields += size;
        decoded += size * 4;
    }

    static Preflight boundSample() {
        return new Preflight(new Limits(2048, 2048, 2048, 2048, 1, 256, 2048, 0, 0, 0), PlatformPolicy.TYPES);
    }

    static Preflight platformTrial() {
        return new Preflight(PlatformPolicy.LIMITS, PlatformPolicy.TYPES);
    }

    private static final class RuntimePolicy {
        static final Map<String, Schema> TYPES = load("/detectany/runtime-trial.fields");
        static final Limits LIMITS = new Limits(512, 512, 512, 512, 2, 256, 1024, 0, 0, 0);
    }

    static Preflight runtimeTrial() {
        return new Preflight(RuntimePolicy.LIMITS, RuntimePolicy.TYPES);
    }

    private static final class MemoryPolicy {
        static final Map<String, Schema> TYPES = load("/detectany/memory-trial.fields");
        static final Limits LIMITS = new Limits(1024, 1024, 1024, 1024, 2, 420, 2048, 0, 0, 0);
    }

    static Preflight memoryTrial() {
        return new Preflight(MemoryPolicy.LIMITS, MemoryPolicy.TYPES);
    }

    private static final class AppPolicy {
        static final Map<String, Schema> TYPES = load("/detectany/app-trial.fields");
        static final Limits LIMITS = new Limits(144, 144, 144, 144, 1, 144, 144, 0, 0, 0);
    }

    static Preflight appTrial() {
        return new Preflight(AppPolicy.LIMITS, AppPolicy.TYPES);
    }

    private static final class EndpointPolicy {
        static final Map<String, Schema> TYPES = load("/detectany/endpoint-trial.fields");
        static final Limits LIMITS = new Limits(144, 144, 144, 144, 1, 144, 144, 0, 0, 0);
    }

    static Preflight endpointTrial() {
        return new Preflight(EndpointPolicy.LIMITS, EndpointPolicy.TYPES);
    }

    private static final class MountPolicy {
        static final Map<String, Schema> TYPES = load("/detectany/mount-trial.fields");
        static final Limits LIMITS = new Limits(32, 32, 32, 32, 1, 4, 32, 0, 0, 0);
        static final Limits ROUND = new Limits(96, 96, 96, 96, 2, 48, 192, 0, 0, 0);
        static final Limits LAYOUT = new Limits(1024, 1024, 1024, 1024, 3, 512, 2304, 0, 0, 0);
    }

    static Preflight mountTrial() {
        return new Preflight(MountPolicy.LIMITS, MountPolicy.TYPES);
    }

    static Preflight mountRound() {
        return new Preflight(MountPolicy.ROUND, MountPolicy.TYPES);
    }

    static Preflight mountLayout() {
        return new Preflight(MountPolicy.LAYOUT, MountPolicy.TYPES);
    }

    private Preflight(Limits limits, Map<String, Schema> types) {
        require(limits != null, LIMIT);
        this.types = types;
        this.limits = limits;
        counts = new int[limits.depth + 1][];
        buffers = new Buffer[limits.depth + 1];
    }

    // Private to one frame and depth. Consume each child before the next sibling resets it.
    private static final class Buffer extends ByteArrayOutputStream {
        void put(long n) {
            if (n < 128 && count < buf.length) {
                buf[count++] = (byte) n;
                return;
            }
            while (n >= 128) {
                write((int) n | 128);
                n >>>= 7;
            }
            write((int) n);
        }

        void append(Buffer child) {
            put(child.count);
            write(child.buf, 0, child.count);
        }

        <T> T parse(Parser<T> parser) {
            try {
                return parser.parseFrom(buf, 0, count);
            } catch (InvalidProtocolBufferException ex) {
                throw new Rejection(MALFORMED);
            }
        }
    }

    <T> T frame(String type, byte[] bytes, boolean compressed, Parser<T> parser) {
        require(!compressed, COMPRESSION);
        require(bytes != null && bytes.length <= limits.frame, LIMIT);
        // Copy once after bounding. All slices see the same snapshot.
        return nested(type, bytes.clone(), 1, parser);
    }

    <T> T nested(String type, byte[] bytes, int depth, Parser<T> parser) {
        if (type.equals("CollectionEnvelope")) require(bytes.length <= limits.envelope, LIMIT);
        return scan(type, new Cursor(bytes, 0, bytes.length), depth).parse(parser);
    }

    private void step() {
        require(++fields <= limits.fields, LIMIT);
    }

    // Rebuild recognized fields only. Never reserialize these bytes for identity or replay checks.
    private Buffer scan(String type, Cursor c, int depth) {
        decoded += c.end - c.pos;
        require(depth <= limits.depth && decoded <= limits.decoded, LIMIT);
        if (type.equals("ObservationRef")) require(++refs <= limits.refs, LIMIT);
        Field[] schema = types.get(type).fields;
        int[] seen = counts[depth];
        if (seen == null || seen.length < schema.length) counts[depth] = seen = new int[schema.length];
        else Arrays.fill(seen, 0, schema.length, 0);
        // Nested calls use a different level. Reuse siblings only within this frame.
        Buffer out = buffers[depth];
        if (out == null) buffers[depth] = out = new Buffer();
        else out.reset();
        while (c.pos < c.end) {
            step();
            int start = c.pos;
            int tag = c.tag(), number = tag >>> 3, wire = tag & 7;
            Field f = number < schema.length ? schema[number] : null;
            if (f == null) {
                require(number >= 1000 && number < 2000, MALFORMED);
                require(limits.unknowns > 0, LIMIT);
                c.skip(wire);
                unknownBytes += c.pos - start;
                require(++unknowns <= limits.unknowns && unknownBytes <= limits.unknownBytes, LIMIT);
                continue;
            }
            int count = seen[number];
            if (f.scalar) {
                boolean packed = f.repeated && wire == 2;
                require(packed || wire == 0, MALFORMED);
                Cursor values = packed ? c.slice(c.varint()) : c;
                if (packed && values.pos == values.end) continue;
                do {
                    if (packed) step();
                    require(++count <= f.count, MALFORMED);
                    long value = values.varint();
                    f.check(value);
                    out.put(number << 3);
                    out.put(value);
                } while (packed && values.pos < values.end);
            } else {
                require(wire == 2 && ++count <= f.count, MALFORMED);
                Cursor part = c.slice(c.varint());
                int size = part.end - part.pos;
                if (f.type.equals("ObservationBlock")) {
                    // Do not let the generated envelope parser merge or eagerly parse a bad item.
                    blocks.add(part);
                } else {
                    f.check(size);
                    if (f.name.equals("payload")) require(size <= limits.payload, MALFORMED);
                    if (f.name.equals("envelope")) require(size <= limits.envelope, LIMIT);
                    out.put(tag);
                    if (f.message) {
                        out.append(scan(f.type, part, depth + 1));
                    } else {
                        out.put(size);
                        out.write(part.bytes, part.pos, size);
                    }
                }
            }
            seen[number] = count;
        }
        for (Field f : schema) {
            require(f == null || !f.required || seen[f.number] != 0, MALFORMED);
        }
        return out;
    }

    // Resolve ownership without decoding values. Ambiguous ownership rejects the entire frame.
    private int owner(Cursor block) {
        Cursor c = new Cursor(block.bytes, block.pos, block.end);
        int id = 0;
        while (c.pos < c.end) {
            step();
            int tag = c.tag();
            if ((tag >>> 3) == 1) {
                require(tag == 8 && id == 0, MALFORMED);
                long value = c.varint();
                require(value > 0 && value <= Integer.MAX_VALUE, MALFORMED);
                id = (int) value;
            } else c.skip(tag & 7);
        }
        require(id != 0, MALFORMED);
        return id;
    }

    <T> Map<Integer, T> items(int depth, Parser<T> parser) {
        Map<Integer, T> result = new HashMap<>();
        for (Cursor block : blocks) {
            int id = owner(block);
            T value = null;
            try {
                require(block.end - block.pos <= limits.block, MALFORMED);
                value = scan("ObservationBlock", block, depth).parse(parser);
            } catch (Rejection ex) {
                if (ex.reason == LIMIT) throw ex;
            }
            result.put(id, result.containsKey(id) ? null : value);
        }
        return result;
    }
}
