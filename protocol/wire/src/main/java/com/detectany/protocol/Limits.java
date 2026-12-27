package com.detectany.protocol;

import static com.detectany.protocol.Contract.*;

/** Immutable process ceilings. A plan can only reduce these values. */
public final class Limits {
    public static final Limits PILOT = new Limits(18432, 16384, 6144, 4096, 8, 4096, 65536, 16, 256, 128);
    public final int frame, envelope, block, payload, depth, fields, decoded, unknowns, unknownBytes, refs;

    public Limits(int frame, int envelope, int block, int payload, int depth, int fields,
                  int decoded, int unknowns, int unknownBytes, int refs) {
        require(frame <= 18432 && envelope <= 16384 && block <= 6144 && payload <= 4096
            && frame >= envelope && envelope >= block && block >= payload && payload > 0
            && depth > 0 && depth <= 8 && fields > 0 && fields <= 4096
            && decoded >= frame && decoded <= 65536 && unknowns >= 0 && unknowns <= 16
            && unknownBytes >= 0 && unknownBytes <= 256 && refs >= 0 && refs <= 128, Contract.Error.LIMIT);
        this.frame = frame;
        this.envelope = envelope;
        this.block = block;
        this.payload = payload;
        this.depth = depth;
        this.fields = fields;
        this.decoded = decoded;
        this.unknowns = unknowns;
        this.unknownBytes = unknownBytes;
        this.refs = refs;
    }
}
