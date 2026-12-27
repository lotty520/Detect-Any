package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static com.detectany.engine.MemoryFacts.*;

/** Reproduce C6 findings from a single admitted snapshot. No diagnostic strings or score. */
public final class MemoryStrategy {
    private MemoryStrategy() {}

    public enum Status { OK, DEGRADED, BLOCKED }

    public static final class Match {
        public final String id, grade, category, framework;

        private Match(String id, String grade, String category, String framework) {
            this.id = id;
            this.grade = grade;
            this.category = category;
            this.framework = framework;
        }
    }

    public static final class Result {
        public final Status status;
        public final List<Match> matches;

        private Result(Status status, List<Match> matches) {
            this.status = status;
            this.matches = Collections.unmodifiableList(matches);
        }
    }

    private static boolean hosting(MemoryFacts facts) {
        if (!facts.reviewed || facts.target == 0) return false;
        boolean anchored = false;
        int engine = 0;
        for (Source source : facts.sources) {
            if (source.role == Role.ANCHOR) {
                if (source.root != facts.target) return false;
                anchored = true;
            } else if (source.role == Role.ENGINE) {
                if (source.root == 0 || source.root == facts.target || (engine != 0 && engine != source.root)) {
                    return false;
                }
                engine = source.root;
            }
        }
        if (!anchored || engine == 0) return false;
        for (Source source : facts.sources) {
            if (source.role == Role.BRIDGE && source.root == engine) return true;
        }
        return false;
    }

    private static void repeat(List<Match> matches, int count, Match match) {
        for (int i = 0; i < count; i++) matches.add(match);
    }

    public static Result evaluate(MemoryFacts facts) {
        if (facts.visibility == Visibility.FAILED) return new Result(Status.BLOCKED, Collections.emptyList());
        List<Match> rows = new ArrayList<>();
        for (Label label : facts.labels) {
            if (label.backing != 0) rows.add(new Match("mem.injected_memfd", "B", "ZYGISK",
                label.backing == 2 ? "lsposed" : "zygisknext"));
        }
        for (Label label : facts.labels) {
            if (label.fragment != 0) rows.add(new Match("mem.known_path", "C", "HOOK",
                label.fragment == 2 ? "lsposed" : null));
        }
        repeat(rows, facts.dirty, new Match("mem.libart_cow", "B", "ZYGISK", null));
        repeat(rows, facts.descriptors, new Match("mem.fd_data_adb", "B", "HOOK", null));
        repeat(rows, facts.uncovered, new Match("mem.hidden_mapping", "B", "ZYGISK", null));
        if (facts.visibility == Visibility.INVISIBLE) rows.add(new Match("mem.maps_tampered", "A", "HOOK", null));
        if (hosting(facts)) rows.add(new Match("hosting.droidplugin", "C", "VIRTUAL_ENV", null));
        return new Result(facts.visibility == Visibility.UNAVAILABLE ? Status.DEGRADED : Status.OK, rows);
    }
}
