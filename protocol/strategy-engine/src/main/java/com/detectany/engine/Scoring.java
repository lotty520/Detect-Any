package com.detectany.engine;

import java.util.*;

/** Compatible logical-source scoring. Never use implementation numbers as independent domains. */
final class Scoring {
    private Scoring() {}

    static final class Rule {
        final String id, domain;
        final int weight;
        final boolean named;
        final List<String> prefixes;
        Rule(String id, String domain, int weight, boolean named, String... prefixes) {
            this.id = id;
            this.domain = domain;
            this.weight = weight;
            this.named = named;
            this.prefixes = Arrays.asList(prefixes);
        }
    }

    private static final List<Rule> RULES = Arrays.asList(
        new Rule("rule.magisk", "magisk", 12, true, "prop.magisk_version"),
        new Rule("rule.lsposed", "lsposed", 12, true, "prop.riru_bridge"),
        new Rule("rule.zygisknext", "zygisknext", 12, true, "prop.zygisk_denylists"),
        new Rule("rule.hook", "HOOK", 15, false, "triple.svc_libc", "triple.java_native"),
        new Rule("rule.frida", "INSTRUMENTATION", 16, false, "path.frida."),
        new Rule("rule.pif", "pif", 12, true, "prop.build_pair.")
    );

    static Rule best(Evidence e, List<Rule> rules) {
        Rule winner = null;
        int length = -1;
        for (Rule r : rules) {
            if (r.id.equals("rule.frida") && !e.category.equals("INSTRUMENTATION")) continue;
            for (String p : r.prefixes) {
                if (!e.id.startsWith(p)) continue;
                if (p.length() > length || p.length() == length && r.named && !winner.named) {
                    winner = r;
                    length = p.length();
                }
            }
        }
        return winner;
    }

    static DecisionResult decide(byte[] scan, AcceptedFacts.Coverage coverage, boolean usable, List<Evidence> trace) {
        return decide(scan, coverage, usable, trace, Collections.emptySet());
    }

    // Exclusions come only from trusted local classification, never from client-supplied labels.
    static DecisionResult decide(byte[] scan, AcceptedFacts.Coverage coverage, boolean usable,
                                 List<Evidence> trace, Set<Evidence> contextOnly) {
        return decide(scan, coverage, usable, trace, contextOnly, RULES);
    }

    static DecisionResult full(byte[] scan, AcceptedFacts.Coverage coverage, boolean usable,
                               List<Evidence> trace, Set<Evidence> contextOnly) {
        return decide(scan, coverage, usable, trace, contextOnly, AndroidRules.V4);
    }

    private static DecisionResult decide(byte[] scan, AcceptedFacts.Coverage coverage, boolean usable,
                                         List<Evidence> trace, Set<Evidence> contextOnly, List<Rule> rules) {
        Map<String, Integer> domains = new LinkedHashMap<>(), bonuses = new LinkedHashMap<>();
        Map<Integer, String> codes = new TreeMap<>();
        Set<List<?>> seen = new HashSet<>();
        Set<Rule> hits = new HashSet<>();
        List<Evidence> middle = new ArrayList<>();
        boolean namedCa = false;
        int sharedMount = 0;
        boolean full = rules != RULES;
        if (full) for (Evidence e : trace) {
            if (!contextOnly.contains(e) && e.source == 2 && e.framework != null &&
                e.category.equals("NETWORK_MITM") && e.grade.equals("C") && e.id.equals("system_ca." + e.framework)) {
                namedCa = true;
            }
        }
        boolean conclusive = false;
        boolean sim = false, battery = false, sensors = false;
        if (!usable && !trace.isEmpty()) throw new IllegalArgumentException("Missing input");
        for (Evidence e : trace) {
            boolean excluded = contextOnly.contains(e);
            // The Android report still lists same-mapping corroboration, without a second charge.
            if (!excluded || full) codes.merge(e.code, e.grade, (a, b) -> a.compareTo(b) < 0 ? a : b);
            if (excluded) continue;
            if (!seen.add(Arrays.asList(e.source, e.id, e.grade, e.category, e.framework))) continue;
            int weight = e.grade.equals("A") ? 40 : e.grade.equals("B") ? 15 : 5;
            if (e.category.equals("ANTI_DETECT_PRESENT")) weight = weight * 3 / 2;
            if (!(namedCa && e.source == 2 && e.id.equals("mount.system_ca_tmpfs") &&
                e.category.equals("NETWORK_MITM") && e.grade.equals("C") && e.framework == null)) {
                domains.merge(e.domain(), weight, Integer::sum);
                if (e.sharedMount) sharedMount += weight;
            }
            if (e.grade.equals("A")) conclusive = true;
            if (e.grade.equals("C")) {
                sim |= e.id.equals("sim.all_absent");
                sensors |= e.id.equals("emulator.sensors_absent");
                battery |= e.id.equals("battery.framework_only") || e.id.equals("battery.zero_temperature")
                    || e.id.equals("battery.level_without_voltage");
            }
            if (e.grade.equals("B")) {
                for (Evidence other : middle) {
                    if (!other.id.equals(e.id) && (!other.domain().equals(e.domain())
                        || (other.framework == null) != (e.framework == null))) conclusive = true;
                }
                middle.add(e);
            }
            Rule rule = best(e, rules);
            if (rule != null) hits.add(rule);
        }
        for (Rule rule : rules) {
            if (hits.contains(rule) && bonuses.putIfAbsent(rule.id, rule.weight) == null)
                domains.merge(rule.domain, rule.weight, Integer::sum);
        }
        conclusive |= sim && battery && sensors;
        double total = 0;
        for (int value : domains.values()) total += Math.sqrt(value);
        int score = Math.min(100, 2 * (int)total);
        score = conclusive ? Math.max(50, score) : Math.min(49, score);
        // Public attribution is split only after nonlinear scoring and B-domain checks.
        if (sharedMount != 0) {
            int named = domains.get("ksu") - sharedMount;
            if (named == 0) domains.remove("ksu");
            else domains.put("ksu", named);
            domains.merge("OVERLAY_MOUNT", sharedMount, Integer::sum);
        }
        List<Integer> ordered = new ArrayList<>(codes.keySet());
        ordered.sort(Comparator.comparing(codes::get));
        return new DecisionResult(usable ? score : null, usable ? conclusive : null, coverage,
            ordered, scan, trace, domains, bonuses);
    }
}
