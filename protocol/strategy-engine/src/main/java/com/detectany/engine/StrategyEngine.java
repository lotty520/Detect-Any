package com.detectany.engine;

/** The snapshot type belongs to the strategy implementation. */
@FunctionalInterface
public interface StrategyEngine<S> {
    DecisionResult evaluate(AcceptedFacts facts, S snapshot);
}
