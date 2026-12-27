package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.apptrial.AppSample;
import java.util.ArrayList;
import java.util.List;

import static com.detectany.engine.AppFacts.*;
import static com.detectany.protocol.Contract.Error.BINDING;
import static com.detectany.protocol.Contract.require;

public final class AppAdmission {
    private AppAdmission() {}

    public static AppFacts validate(byte[] bytes, Profile profile) {
        require(profile != null, BINDING);
        AppSample sample = Wire.appTrial(bytes);
        State state = State.valueOf(sample.getState().name());
        require((state == State.UNCONFIGURED) == profile.targets.isEmpty(), BINDING);
        require(sample.getRelationsCount() == (state == State.COMPLETE ? profile.targets.size() : 0), BINDING);
        List<Relation> rows = new ArrayList<>(sample.getRelationsCount());
        for (int i = 0; i < sample.getRelationsCount(); i++) {
            Relation relation = Relation.valueOf(sample.getRelations(i).name());
            require(relation == Relation.NOT_OBSERVED || relation.mode == profile.targets.get(i).mode, BINDING);
            rows.add(relation);
        }
        return new AppFacts(profile, state, rows);
    }
}
