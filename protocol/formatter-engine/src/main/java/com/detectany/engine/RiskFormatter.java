package com.detectany.engine;

/** The formatter receives a finalized decision and an authorized view context. */
@FunctionalInterface
public interface RiskFormatter<C, V> {
    V format(DecisionResult decision, C authorizedContext);
}
