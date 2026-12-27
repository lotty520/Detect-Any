package com.detectany.engine;

import java.util.*;

/** Local authorized views. This type never enters the public response schema. */
public final class TraceFormatter implements RiskFormatter<TraceFormatter.Context,TraceFormatter.View> {
    public enum Audience { BUSINESS, DETAIL, AUDIT }
    public enum Language { EN, ZH }

    public static final class Context {
        private final Audience requested;
        private final Language language;
        private final Set<Long> allowed;
        private final byte[] scan;
        public Context(byte[] scan, Audience ceiling, Audience requested, int version, Language language, Set<Long> allowed) {
            if (version != 1 || scan.length != 16 || requested.compareTo(ceiling) > 0)
                throw new SecurityException("Unauthorized view");
            this.scan = scan.clone();
            this.requested = requested;
            this.language = Objects.requireNonNull(language);
            this.allowed = new HashSet<>(allowed);
        }
    }

    public static final class View {
        public final SummaryFormatter.Summary summary;
        public final String heading;
        public final List<Long> references;
        public final Map<Integer,List<Integer>> indices;
        public final Map<String,Integer> bonuses, domains;
        public final List<String> rules;
        private View(DecisionResult decision, Context context) {
            if (!Arrays.equals(decision.scanId(),context.scan)) throw new SecurityException("Wrong scan");
            summary = new SummaryFormatter().format(decision,SummaryFormatter.Access.BUSINESS_V1);
            heading = context.language == Language.EN ? "Assessment" : "\u8bc4\u4f30";
            boolean audit = context.requested == Audience.AUDIT;
            Map<Long,Integer> visible = new LinkedHashMap<>();
            Map<Integer,Set<Integer>> byCode = new LinkedHashMap<>();
            List<String> names = new ArrayList<>();
            if (context.requested != Audience.BUSINESS) for (Evidence e : decision.evidence) {
                if (!context.allowed.containsAll(e.references)) {
                    if (audit) throw new SecurityException("Incomplete audit access");
                    continue;
                }
                if (audit) names.add(e.id);
                for (long ref : e.references) {
                    int index = visible.computeIfAbsent(ref,k -> visible.size());
                    byCode.computeIfAbsent(e.code,k -> new LinkedHashSet<>()).add(index);
                }
            }
            references = Collections.unmodifiableList(new ArrayList<>(visible.keySet()));
            Map<Integer,List<Integer>> rows = new LinkedHashMap<>();
            for (Map.Entry<Integer,Set<Integer>> e : byCode.entrySet())
                rows.put(e.getKey(),Collections.unmodifiableList(new ArrayList<>(e.getValue())));
            indices = Collections.unmodifiableMap(rows);
            rules = Collections.unmodifiableList(names);
            bonuses = audit ? decision.bonuses : Collections.emptyMap();
            domains = audit ? decision.domains : Collections.emptyMap();
        }
    }

    @Override public View format(DecisionResult decision, Context context) { return new View(decision,context); }
}
