package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static com.detectany.engine.EndpointFacts.*;

/** Reproduce C4 coverage and ordered evidence, without exposing local endpoint names. */
public final class EndpointStrategy {
    private EndpointStrategy() {}

    public enum Source { TABLE, FILE }
    public enum Reason { NONE, DEGRADED, PLATFORM_LIMIT }

    public static final class Match {
        public final Target target;
        public final Source source;

        private Match(Target target, Source source) {
            this.target = target;
            this.source = source;
        }
    }

    public static final class Result {
        public final Reason reason;
        public final int inaccessibleFiles;
        public final List<Match> matches;

        private Result(Reason reason, int inaccessibleFiles, List<Match> matches) {
            this.reason = reason;
            this.inaccessibleFiles = inaccessibleFiles;
            this.matches = Collections.unmodifiableList(matches);
        }
    }

    public static Result evaluate(EndpointFacts facts) {
        List<Match> matches = new ArrayList<>();
        Reason reason;
        switch (facts.table) {
            case RESTRICTED:
                reason = Reason.PLATFORM_LIMIT;
                break;
            case READ_FAILED:
                reason = Reason.DEGRADED;
                break;
            case READ:
                reason = Reason.NONE;
                for (int i = 0; i < facts.relations.size(); i++) {
                    if (facts.relations.get(i) != Relation.NONE) {
                        matches.add(new Match(facts.profile.targets.get(i), Source.TABLE));
                    }
                }
                break;
            default:
                throw new IllegalArgumentException("Unknown table state");
        }
        // The legacy coverage reason concerns the table only. Track file uncertainty separately.
        int index = 0, unknown = 0;
        for (Target target : facts.profile.targets) {
            if (!target.file) continue;
            FileState state = facts.files.get(index++);
            if (state == FileState.PRESENT) matches.add(new Match(target, Source.FILE));
            if (state == FileState.INACCESSIBLE) unknown++;
        }
        return new Result(reason, unknown, matches);
    }
}
