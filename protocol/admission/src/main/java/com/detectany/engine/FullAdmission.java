package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.platformtrial.FullProperties;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.List;
import static com.detectany.engine.FullFacts.*;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.Contract.Error.*;

public final class FullAdmission {
    private FullAdmission() {}

    public static Paths paths(byte[] bytes, List<Target> targets) {
        ByteString data = Wire.fullPaths(bytes).getStates();
        require(data.size() == targets.size(), BINDING);
        List<Integer> states = new ArrayList<>(data.size());
        for (int i = 0; i < data.size(); i++) {
            require(targets.get(i).kind != Kind.PROPERTY, BINDING);
            states.add((int)data.byteAt(i));
        }
        return new Paths(targets, states);
    }

    public static Properties properties(byte[] bytes, List<Target> targets) {
        FullProperties data = Wire.fullProperties(bytes);
        require(data.getPredicatesCount() == targets.size(), BINDING);
        for (Target target : targets) require(target.kind == Kind.PROPERTY, BINDING);
        require(data.getPairsCount() == 6 && (!data.getResidue() || data.getBoot() == 1), MALFORMED);
        int next = 0;
        for (int state : data.getAreasList()) {
            int group = state >>> 2;
            require(group <= next && (state & 3) != 0, MALFORMED);
            if (group == next) next++;
        }
        return new Properties(targets, data.getPredicatesList(), data.getPairsList(), data.getAreasList(),
            data.getBoot(), data.getResidue(), data.getDebug(), data.getTestKeys());
    }
}
