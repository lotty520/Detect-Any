package com.detectany.core.model

/**
 * Evidence grade and base weight before domain aggregation.
 */
enum class Confidence(val weight: Int) {
    /** A strong invariant can establish a verdict alone. */
    A(40),

    /** Behavioral evidence requires independent corroboration. */
    B(15),

    /** A weak observation cannot establish a verdict alone. */
    C(5),
}
