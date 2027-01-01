package com.detectany.protocol;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static com.detectany.protocol.Contract.Error.*;
import static com.detectany.protocol.Contract.require;

/** Closed, versioned observation frame. A field describes a platform reading, never a verdict. */
public final class ObservationV4 {
    private ObservationV4() {}
    private static final int MAGIC = 0x44414f04;
    public static final int PLAN = 4003;
    public static final String TYPE = "application/vnd.detectany.observations-v4";

    public enum Field {
        PATH(1, 1, 512, 2048), PROPERTY(2, 1, 4096, 4096),
        SIGNING(3, 1, 16, 8192), CODE(4, 1, 128, 256), TRACE(5, 1, 1, 32),
        PROPERTY_AREA(6, 2, 256, 1024), MOUNT(7, 2, 1024, 4096),
        CERTIFICATE(8, 2, 256, 8192), ENDPOINT(9, 2, 256, 1024),
        APPLICATION(10, 2, 513, 255), SERVICE(11, 2, 129, 1024),
        MAPPING(12, 2, 4096, 2048), DEVICE(13, 2, 64, 1024),
        BEHAVIOR(14, 2, 128, 256), RUNTIME(15, 2, 256, 1024),
        ENVIRONMENT(16, 2, 128, 512), POSTURE(17, 2, 128, 512),
        DISPLAY(18, 2, 128, 512), INPUT(19, 2, 512, 128),
        CLAIM(20, 3, 3, 32), ATTESTATION(21, 3, 8, 8192);

        public final int id, firstTier, maxRows, maxBytes;
        Field(int id, int tier, int rows, int bytes) {
            this.id = id;
            firstTier = tier;
            maxRows = rows;
            maxBytes = bytes;
        }
    }

    public enum State {
        COMPLETE(1), PARTIAL(2), RESTRICTED(3), UNAVAILABLE(4), UNCONFIGURED(5);
        final int code;
        State(int code) { this.code = code; }
        static State read(int code) {
            for (State s : values()) if (s.code == code) return s;
            throw new Contract.Rejection(MALFORMED);
        }
    }

    public static int limit(int tier) {
        require(tier >= 1 && tier <= 3, BINDING);
        return tier == 1 ? 65536 : tier == 2 ? 1048576 : 1114112;
    }

    public static final class Row {
        private final String key;
        private final byte[] value;
        public Row(String key, byte[] value) {
            require(key != null && value != null && key.length() <= 2048 && value.length <= 8192, LIMIT);
            this.key = key;
            this.value = value.clone();
        }
        public String key() { return key; }
        public byte[] value() { return value.clone(); }
    }

    public static final class Reading {
        public final State state;
        public final List<Row> rows;
        public Reading(State state, List<Row> rows) {
            require(state != null && rows != null && rows.size() <= 4096, MALFORMED);
            this.state = state;
            this.rows = Collections.unmodifiableList(new ArrayList<>(rows));
        }
    }

    private static String text(byte[] bytes) {
        try {
            String value = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            require(value.indexOf('\0') < 0, MALFORMED);
            return value;
        } catch (CharacterCodingException e) {
            throw new Contract.Rejection(MALFORMED);
        }
    }

    private static void validate(Field field, Row row, Set<String> keys) {
        require(row != null && !row.key.isEmpty() && keys.add(row.key), MALFORMED);
        require(row.value.length <= field.maxBytes && row.key.getBytes(StandardCharsets.UTF_8).length <= 2048, LIMIT);
        require(row.value.length > 0 || field == Field.PROPERTY, MALFORMED);
        if (field == Field.SIGNING || field == Field.CERTIFICATE || field == Field.ATTESTATION) {
            // Only a single canonical X.509 certificate, never a key or a trailing object.
            try {
                ByteArrayInputStream in = new ByteArrayInputStream(row.value);
                java.security.cert.Certificate cert = java.security.cert.CertificateFactory
                    .getInstance("X.509").generateCertificate(in);
                require(in.available() == 0 && Arrays.equals(cert.getEncoded(), row.value), MALFORMED);
            } catch (java.security.cert.CertificateException invalid) {
                throw new Contract.Rejection(MALFORMED);
            }
        } else {
            String value = text(row.value);
            if (field == Field.APPLICATION || field == Field.SERVICE) {
                String header = field == Field.APPLICATION ? "apps3" : "services3";
                if (keys.contains(header)) {
                    require(keys.size()==1 || !row.key.equals(header), MALFORMED);
                    return; // The entire v3 vector is validated below.
                }
                require(row.value.length <= 9, LIMIT);
                if (keys.size() == 1) {
                    require(row.key.equals("version") && value.matches("[1-9][0-9]{0,8}"), MALFORMED);
                } else if (field == Field.APPLICATION) {
                    if (row.key.equals("p0")) {
                        require(keys.size() >= 3 && value.matches("[DNRU]"), MALFORMED);
                    } else {
                        require(!keys.contains("p0") && keys.size() <= 65 &&
                            row.key.equals("a" + (keys.size() - 2)) && value.matches("[NVUDECX]"), MALFORMED);
                    }
                } else if (row.key.startsWith("r")) {
                    require(row.key.matches("r(0|[1-9][0-9]?)") && value.matches("[NIEU]"), MALFORMED);
                } else {
                    require(row.key.matches("s(0|[1-9][0-9]?)") &&
                        value.matches("[01],[1-9][0-9]?,[1-9][0-9]?"), MALFORMED);
                }
            }
        }
    }

    private static void count(Field field, State state, int size) {
        require(size <= field.maxRows, LIMIT);
        if (field == Field.APPLICATION || field == Field.SERVICE) {
            if (state == State.COMPLETE || state == State.PARTIAL) require(size > 0, MALFORMED);
        }
        require(state == State.COMPLETE || state == State.PARTIAL || size == 0, MALFORMED);
        require(state != State.PARTIAL || size > 0, MALFORMED);
    }

    private static void inventory(Field field, State state, List<Row> rows) {
        if (VisibleInventory.current(field,rows)) VisibleInventory.check(field,state,rows);
        else if (field == Field.APPLICATION && !rows.isEmpty())
            require(rows.size() >= 2 && rows.size() <= 66, MALFORMED);
    }

    /** The L3 challenge binds every observation except the chain created in response. */
    public static byte[] challenge(String token, byte[] round, Map<Field, Reading> fields) {
        require(token != null && token.matches("[a-zA-Z0-9_-]{43}"), BINDING);
        Map<Field, Reading> base = new EnumMap<>(Field.class);
        base.putAll(fields);
        base.put(Field.ATTESTATION, new Reading(State.UNAVAILABLE, Collections.emptyList()));
        byte[] frame = encode(3, round, base);
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            digest.update("DetectAny/L3/v4/".getBytes(StandardCharsets.US_ASCII));
            digest.update(token.getBytes(StandardCharsets.US_ASCII));
            return digest.digest(frame);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
    }

    public static byte[] encode(int tier, byte[] round, Map<Field, Reading> fields) {
        int limit = limit(tier);
        require(round != null && round.length == 16 && fields != null, BINDING);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        int blocks = 0, rows = 0;
        try {
            out.writeInt(MAGIC);
            out.writeShort(PLAN);
            out.writeByte(tier);
            out.write(round);
            for (Field field : Field.values()) {
                if (field.firstTier > tier) continue;
                Reading reading = fields.get(field);
                require(reading != null, BINDING);
                count(field, reading.state, reading.rows.size());
                inventory(field, reading.state, reading.rows);
                blocks++;
                out.writeByte(field.id);
                out.writeByte(reading.state.code);
                out.writeShort(reading.rows.size());
                Set<String> keys = new HashSet<>();
                for (Row row : reading.rows) {
                    validate(field, row, keys);
                    byte[] key = row.key.getBytes(StandardCharsets.UTF_8);
                    require(row.key.equals(text(key)), MALFORMED);
                    require(buffer.size() + 4 + key.length + row.value.length <= limit, LIMIT);
                    out.writeShort(key.length);
                    out.write(key);
                    out.writeShort(row.value.length);
                    out.write(row.value);
                    rows++;
                }
            }
            VisibleInventory.pair(fields);
            require(blocks == fields.size() && rows > 0, BINDING);
            require(buffer.size() <= limit, LIMIT);
            return buffer.toByteArray();
        } catch (IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static byte[] part(DataInputStream in, int max) throws IOException {
        int size = in.readUnsignedShort();
        require(size <= max && size <= in.available(), LIMIT);
        byte[] data = new byte[size];
        in.readFully(data);
        return data;
    }

    public static Map<Field, Reading> decode(int tier, byte[] round, byte[] data) {
        require(data != null && data.length <= limit(tier), LIMIT);
        require(round != null && round.length == 16, BINDING);
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
        EnumMap<Field, Reading> result = new EnumMap<>(Field.class);
        int total = 0;
        try {
            require(in.readInt() == MAGIC && in.readUnsignedShort() == PLAN, VERSION);
            require(in.readUnsignedByte() == tier, BINDING);
            byte[] id = new byte[16];
            in.readFully(id);
            require(Arrays.equals(round, id), BINDING);
            for (Field field : Field.values()) {
                if (field.firstTier > tier) continue;
                require(in.readUnsignedByte() == field.id, BINDING);
                State state = State.read(in.readUnsignedByte());
                int size = in.readUnsignedShort();
                count(field, state, size);
                List<Row> rows = new ArrayList<>(size);
                Set<String> keys = new HashSet<>();
                for (int i = 0; i < size; i++) {
                    Row row = new Row(text(part(in, 2048)), part(in, field.maxBytes));
                    validate(field, row, keys);
                    rows.add(row);
                }
                inventory(field, state, rows);
                result.put(field, new Reading(state, rows));
                total += size;
            }
            require(total > 0 && in.read() == -1, MALFORMED);
            VisibleInventory.pair(result);
            return Collections.unmodifiableMap(result);
        } catch (IOException invalid) {
            throw new Contract.Rejection(MALFORMED);
        }
    }
}
