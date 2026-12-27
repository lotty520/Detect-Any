package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.endpointtrial.EndpointSample;
import com.detectany.protocol.endpointtrial.UnixRelation;
import java.util.ArrayList;
import java.util.List;

import static com.detectany.engine.EndpointFacts.*;
import static com.detectany.protocol.Contract.Error.BINDING;
import static com.detectany.protocol.Contract.require;

public final class EndpointAdmission {
    private EndpointAdmission() {}

    public static EndpointFacts validate(byte[] bytes, Profile profile) {
        require(profile != null, BINDING);
        EndpointSample sample = Wire.endpointTrial(bytes);
        Table table = Table.valueOf(sample.getTable().name());
        require(profile.tableAllowed == (table != Table.RESTRICTED), BINDING);
        require(sample.getRelationsCount() == (table == Table.READ ? profile.targets.size() : 0), BINDING);
        require(sample.getFilesCount() == profile.fileCount, BINDING);
        List<Relation> relations = new ArrayList<>();
        for (UnixRelation value : sample.getRelationsList()) relations.add(Relation.valueOf(value.name()));
        List<FileState> files = new ArrayList<>();
        for (com.detectany.protocol.endpointtrial.FileState value : sample.getFilesList()) {
            files.add(FileState.valueOf(value.name()));
        }
        return new EndpointFacts(profile, table, relations, files);
    }
}
