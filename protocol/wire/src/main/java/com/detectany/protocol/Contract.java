package com.detectany.protocol;

/** Public framing constants. The pilot accepts only binary v1 messages. */
public final class Contract {
    private Contract() {}

    public static final int MAJOR = 1;
    public static final int MINOR = 0;

    public enum Error { VERSION, MALFORMED, LIMIT, BINDING, COMPRESSION, PLAN }

    public static final class Rejection extends IllegalArgumentException {
        public final Error reason;
        public Rejection(Error reason) {
            super(reason.name());
            this.reason = reason;
        }
    }

    public static void require(boolean ok, Error reason) {
        if (!ok) throw new Rejection(reason);
    }

    public static void version(int major, int minor) {
        require(major == MAJOR && minor >= 0 && minor <= 65535, Error.VERSION);
    }
}
