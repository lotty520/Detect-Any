package com.detectany.engine;

/** Admitted C2 observations for the fixed offline comparison. Missing counts have no numeric value. */
public final class MountFacts {
    public enum View { UNAVAILABLE, EMPTY, PARTIAL, COMPLETE, OVER_LIMIT }
    public enum Registration { SKIPPED, UNCONFIGURED, UNAVAILABLE, EMPTY, PRESENT, ABSENT }

    public final View view;
    public final Integer count;
    public final Registration registration;

    MountFacts(View view, Integer count, Registration registration) {
        this.view = view;
        this.count = count;
        this.registration = registration;
    }
}
