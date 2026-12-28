package bench;

import com.detectany.engine.CollectionResultV1;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** In-memory D5 counters for a single device and tier. No frames or business values retained. */
public final class Bench {
    private static final Map<String,Integer> keys = new ConcurrentHashMap<>();
    private static final Map<InetSocketAddress,Long> tls = new ConcurrentHashMap<>();
    private static final ThreadLocal<Row> current = new ThreadLocal<>();
    private static final Row[] rows = new Row[220];
    private static final int[][] checks = new int[4][4];

    public static final class Row {
        public long start, decoded, admitted, strategy, format, callback, json, handshake;
        public int size;
        String coverage = "-";
    }

    public static void prepare(byte[] first) throws IOException {
        for (int i = 0; i < rows.length; i++) {
            byte[] token = i == 0 ? first : System.in.readNBytes(64);
            if (token.length != 64 || keys.put(new String(token, StandardCharsets.US_ASCII),i) != null)
                throw new IOException("Invalid benchmark credentials");
        }
    }
    public static void beginTls(InetSocketAddress address) { tls.put(address,System.nanoTime()); }
    public static boolean authorize(String raw) {
        Integer i = keys.remove(raw);
        if (i == null) return false;
        current.set(rows[i] = new Row());
        return true;
    }
    public static Row row() { return Objects.requireNonNull(current.get()); }
    public static void headers(InetSocketAddress address) {
        row().handshake = System.nanoTime() - tls.remove(address);
    }
    public static synchronized void count(CollectionResultV1 result) {
        Row r = row();
        int i = Arrays.asList(rows).indexOf(r);
        if (i < 0 || !r.coverage.equals("-")) throw new IllegalStateException();
        int group = (i / 11 % 2) * 2 + (i % 11 == 0 ? 0 : 1);
        int kind = result.risk == null ? 0 : result.risk.conclusive ? 1 : result.risk.riskCodes.isEmpty() ? 2 : 3;
        var states = List.of("COMPLETE","PARTIAL","RESTRICTED","UNAVAILABLE","UNCONFIGURED");
        var counts = new StringBuilder();
        for (var item : result.items) {
            int state = states.indexOf(item.status);
            if (state < 0) throw new IllegalStateException();
            counts.append(state);
        }
        r.coverage = counts.toString();
        checks[group][kind]++;
    }
    public static synchronized void report() {
        for (Row r : rows) {
            if (r == null || r.json == 0) System.out.println("-");
            else System.out.printf(Locale.ROOT,"%s %d %d %d %d %d %d %d %d%n", r.coverage, r.size,
                r.handshake/1000, (r.decoded-r.start)/1000, (r.admitted-r.decoded)/1000,
                r.strategy/1000, r.format/1000, r.callback/1000, r.json/1000);
        }
        for (int[] group : checks) System.out.println(Arrays.toString(group));
        System.out.flush();
    }
}
