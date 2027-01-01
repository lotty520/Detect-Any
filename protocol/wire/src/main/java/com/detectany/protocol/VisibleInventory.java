package com.detectany.protocol;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import static com.detectany.protocol.ObservationV4.*;
import static com.detectany.protocol.Contract.Error.MALFORMED;
import static com.detectany.protocol.Contract.require;

/** Name-only v3 inputs. No target data, trust decisions or signature claims. */
public final class VisibleInventory {
    private VisibleInventory() {}
    public static final int APPS = 512, SERVICES = 64, BYTES = 65536, COMPONENT_BYTES = 1022;
    public static final int TRUNCATED = 1, INVALID = 2, SETTINGS_MISSING = 4,
        MANAGER_MISSING = 8, DISAGREEMENT = 16;
    private static final Pattern PACKAGE = Pattern.compile("[A-Za-z][A-Za-z0-9_]*+(?:\\.[A-Za-z][A-Za-z0-9_]*+)++");
    private static final Pattern CLASS = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*+(?:\\.[A-Za-z_$][A-Za-z0-9_$]*+)*+");
    private static final Pattern HEADER = Pattern.compile("3,(?:0|[1-9][0-9]{0,4}),(?:0|[1-9][0-9]?)");

    public static boolean validPackage(String value) {
        return value.length() <= 255 && PACKAGE.matcher(value).matches();
    }
    public static boolean validComponent(String value) {
        int slash = value.indexOf('/');
        return slash > 0 && value.length() <= COMPONENT_BYTES &&
            validPackage(value.substring(0,slash)) && CLASS.matcher(value.substring(slash+1)).matches();
    }
    public static boolean current(Field f, List<Row> rows) {
        return !rows.isEmpty() && (f == Field.APPLICATION && "apps3".equals(rows.get(0).key())
            || f == Field.SERVICE && "services3".equals(rows.get(0).key()));
    }
    public static void pair(Map<Field,Reading> fields) {
        Reading a = fields.get(Field.APPLICATION), s = fields.get(Field.SERVICE);
        if (a != null && s != null && !a.rows.isEmpty() && !s.rows.isEmpty())
            require(current(Field.APPLICATION,a.rows) == current(Field.SERVICE,s.rows), MALFORMED);
    }
    private static String text(Row r) {
        return new String(r.value(), StandardCharsets.UTF_8);
    }
    public static void check(Field field, State state, List<Row> rows) {
        require(current(field,rows), MALFORMED);
        boolean apps = field == Field.APPLICATION;
        require(rows.size() <= 1 + (apps ? APPS : SERVICES), MALFORMED);
        String header = text(rows.get(0));
        require(HEADER.matcher(header).matches(), MALFORMED);
        String[] parts = header.split(",");
        int flags = Integer.parseInt(parts[2]);
        require((flags & ~(apps ? 3 : 31)) == 0 && (flags & 12) != 12, MALFORMED);
        require((flags & 12) == 0 || (flags & DISAGREEMENT) == 0, MALFORMED);
        require(state == (flags == 0 && "0".equals(parts[1]) ? State.COMPLETE : State.PARTIAL), MALFORMED);
        int bytes = 0;
        String previous = "";
        boolean mismatch = false;
        for (int i=1; i<rows.size(); i++) {
            Row row = rows.get(i);
            bytes += row.value().length;
            require(bytes <= BYTES && row.key().equals((apps ? "v" : "s") + (i-1)), MALFORMED);
            String value = text(row);
            if (!apps) {
                require(value.length()>2 && value.charAt(1)==':', MALFORMED);
                char code = value.charAt(0);
                require("BMS".indexOf(code)>=0, MALFORMED);
                if ((flags & SETTINGS_MISSING)!=0) require(code=='M', MALFORMED);
                else if ((flags & MANAGER_MISSING)!=0) require(code=='S', MALFORMED);
                else mismatch |= code!='B';
                value = value.substring(2);
            }
            require(previous.compareTo(value)<0 && (apps ? validPackage(value) : validComponent(value)), MALFORMED);
            previous = value;
        }
        require(mismatch == ((flags & DISAGREEMENT)!=0), MALFORMED);
    }
}
