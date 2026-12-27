package com.detectany.engine;

import java.util.*;

/** Internal trace. References belong to the containing decision's scan. */
public final class Evidence {
    public final int source, code;
    public final String id, grade, category, framework;
    public final List<Long> references;
    final boolean sharedMount;

    public Evidence(int source, String id, String grade, String category, String framework,
                    int code, List<Long> references) {
        this(source, id, grade, category, framework, code, references, false);
    }

    Evidence(int source, String id, String grade, String category, String framework,
             int code, List<Long> references, boolean sharedMount) {
        this.sharedMount = sharedMount;
        if (source <= 0 || id.isEmpty() || category.isEmpty() || references.isEmpty()
            || !(grade.equals("A") || grade.equals("B") || grade.equals("C"))) {
            throw new IllegalArgumentException("Invalid trace");
        }
        this.source = source;
        this.id = id;
        this.grade = grade;
        this.category = category;
        this.framework = framework;
        this.code = code;
        this.references = AcceptedFacts.immutable(references);
    }

    public String domain() { return framework == null ? category : framework; }
}
