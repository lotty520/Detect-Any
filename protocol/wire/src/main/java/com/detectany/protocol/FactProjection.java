package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import java.io.IOException;

import static com.detectany.protocol.Contract.Error.LIMIT;
import static com.detectany.protocol.Contract.require;

/** Only allowlisted fields cross the boundary, including inside references. */
public final class FactProjection {
    private FactProjection() {}

    public static ByteString paths(Iterable<PathRow> rows) {
        return encode(rows, PathBatch.ROWS_FIELD_NUMBER, FactProjection::path);
    }

    public static ByteString properties(Iterable<PropertyRow> rows) {
        return encode(rows, PropertyBatch.ROWS_FIELD_NUMBER, FactProjection::property);
    }

    private interface Writer<T> {
        void write(CodedOutputStream out, T row) throws IOException;
    }

    // V1 contains at most 12 scalar fields and two fixed-shape references per row.
    // Use one bounded scratch array per batch. Never serialize an incoming message directly.
    private static <T> ByteString encode(Iterable<T> rows, int field, Writer<T> writer) {
        byte[] scratch = new byte[256];
        ByteString.Output bytes = ByteString.newOutput(256);
        CodedOutputStream batch = CodedOutputStream.newInstance(bytes, 256);
        int count = 0;
        try {
            for (T row : rows) {
                require(++count <= 64, LIMIT);
                CodedOutputStream out = CodedOutputStream.newInstance(scratch);
                writer.write(out, row);
                int size = out.getTotalBytesWritten();
                require(batch.getTotalBytesWritten() + CodedOutputStream.computeTagSize(field)
                    + CodedOutputStream.computeUInt32SizeNoTag(size) + size <= Limits.PILOT.payload, LIMIT);
                batch.writeByteArray(field, scratch, 0, size);
            }
            batch.flush();
            return bytes.toByteString();
        } catch (IOException ex) {
            throw new Contract.Rejection(LIMIT);
        }
    }

    private static void path(CodedOutputStream out, PathRow row) throws IOException {
        out.writeUInt32(PathRow.OBSERVATION_ID_FIELD_NUMBER, row.getObservationId());
        out.writeUInt32(PathRow.TARGET_ID_FIELD_NUMBER, row.getTargetId());
        out.writeEnum(PathRow.DIRECT_FIELD_NUMBER, row.getDirect().getNumber());
        out.writeEnum(PathRow.LIBC_FIELD_NUMBER, row.getLibc().getNumber());
        out.writeEnum(PathRow.JAVA_FIELD_NUMBER, row.getJava().getNumber());
        if (row.hasKind()) out.writeEnum(PathRow.KIND_FIELD_NUMBER, row.getKind().getNumber());
        if (row.hasExecutable()) out.writeBool(PathRow.EXECUTABLE_FIELD_NUMBER, row.getExecutable());
        out.writeEnum(PathRow.NATIVE_DELTA_FIELD_NUMBER, row.getNativeDelta().getNumber());
        out.writeEnum(PathRow.JAVA_DELTA_FIELD_NUMBER, row.getJavaDelta().getNumber());
        out.writeEnum(PathRow.EXISTENCE_CONFIRMATION_FIELD_NUMBER, row.getExistenceConfirmation().getNumber());
    }

    private static void property(CodedOutputStream out, PropertyRow row) throws IOException {
        require(row.getRelationRefsCount() <= 2, LIMIT);
        out.writeUInt32(PropertyRow.OBSERVATION_ID_FIELD_NUMBER, row.getObservationId());
        out.writeUInt32(PropertyRow.TARGET_ID_FIELD_NUMBER, row.getTargetId());
        out.writeEnum(PropertyRow.SOURCE_FIELD_NUMBER, row.getSource().getNumber());
        out.writeEnum(PropertyRow.STATE_FIELD_NUMBER, row.getState().getNumber());
        if (row.hasMatch()) out.writeEnum(PropertyRow.MATCH_FIELD_NUMBER, row.getMatch().getNumber());
        if (row.hasPredicateResult()) out.writeEnum(PropertyRow.PREDICATE_RESULT_FIELD_NUMBER, row.getPredicateResult().getNumber());
        if (row.hasRelation()) out.writeEnum(PropertyRow.RELATION_FIELD_NUMBER, row.getRelation().getNumber());
        if (row.hasBootState()) out.writeEnum(PropertyRow.BOOT_STATE_FIELD_NUMBER, row.getBootState().getNumber());
        out.writeEnum(PropertyRow.SAMPLE_PHASE_FIELD_NUMBER, row.getSamplePhase().getNumber());
        if (row.hasPredicateId()) out.writeUInt32(PropertyRow.PREDICATE_ID_FIELD_NUMBER, row.getPredicateId());
        for (ObservationRef ref : row.getRelationRefsList()) {
            require(ref.getScanId().size() == 16, LIMIT);
            int size = CodedOutputStream.computeBytesSize(ObservationRef.SCAN_ID_FIELD_NUMBER, ref.getScanId())
                + CodedOutputStream.computeUInt32Size(ObservationRef.ITEM_ID_FIELD_NUMBER, ref.getItemId())
                + CodedOutputStream.computeUInt32Size(ObservationRef.OBSERVATION_ID_FIELD_NUMBER, ref.getObservationId());
            out.writeTag(PropertyRow.RELATION_REFS_FIELD_NUMBER, com.google.protobuf.WireFormat.WIRETYPE_LENGTH_DELIMITED);
            out.writeUInt32NoTag(size);
            out.writeBytes(ObservationRef.SCAN_ID_FIELD_NUMBER, ref.getScanId());
            out.writeUInt32(ObservationRef.ITEM_ID_FIELD_NUMBER, ref.getItemId());
            out.writeUInt32(ObservationRef.OBSERVATION_ID_FIELD_NUMBER, ref.getObservationId());
        }
        if (row.hasCompleteness()) out.writeEnum(PropertyRow.COMPLETENESS_FIELD_NUMBER, row.getCompleteness().getNumber());
        if (row.hasFallbackReason()) out.writeEnum(PropertyRow.FALLBACK_REASON_FIELD_NUMBER, row.getFallbackReason().getNumber());
    }
}
