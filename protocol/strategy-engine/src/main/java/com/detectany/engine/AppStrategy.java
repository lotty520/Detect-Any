package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static com.detectany.engine.AppFacts.*;

/** Application-list evidence is display-only and has no scoring output. */
public final class AppStrategy {
    private AppStrategy() {}

    public enum EvidenceKind { NAME_ONLY, CERTIFICATE, CONTENT, UNCONFIRMED_CONTENT }

    public static final class Match {
        public final String id, category, framework;
        public final Grade grade;
        public final EvidenceKind evidence;

        private Match(Target target, EvidenceKind evidence) {
            this.id = target.id;
            this.category = target.category;
            this.framework = target.framework;
            this.evidence = evidence;
            boolean verified = evidence == EvidenceKind.CERTIFICATE || evidence == EvidenceKind.CONTENT;
            this.grade = verified && target.grade != Grade.C ? Grade.B : Grade.C;
        }
    }

    public static final class Result {
        public final State state;
        public final List<Match> listEvidence;

        private Result(State state, List<Match> matches) {
            this.state = state;
            this.listEvidence = Collections.unmodifiableList(matches);
        }
    }

    public static Result evaluate(AppFacts facts) {
        List<Match> matches = new ArrayList<>();
        for (int i = 0; i < facts.relations.size(); i++) {
            Target target = facts.profile.targets.get(i);
            switch (facts.relations.get(i)) {
                case NOT_OBSERVED:
                case PIN_UNAVAILABLE:
                case PIN_DIFFERENT:
                    break;
                case PIN_EQUAL:
                    matches.add(new Match(target, EvidenceKind.CERTIFICATE));
                    break;
                case CONTENT_PRESENT:
                    matches.add(new Match(target, EvidenceKind.CONTENT));
                    break;
                case CONTENT_UNCONFIRMED:
                    matches.add(new Match(target, EvidenceKind.UNCONFIRMED_CONTENT));
                    break;
                case VISIBLE:
                    matches.add(new Match(target, EvidenceKind.NAME_ONLY));
                    break;
                default:
                    throw new IllegalArgumentException("Unknown application relation");
            }
        }
        return new Result(facts.state, matches);
    }
}
