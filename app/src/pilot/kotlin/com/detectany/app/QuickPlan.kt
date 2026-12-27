package com.detectany.app

import com.detectany.collectors.props.PropertyCollector
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.data.signature.*
import java.util.Collections
import java.util.concurrent.atomic.AtomicReference

/** Text and predicates stay local. This part has no grades or scoring rules. */
internal data class Targets(
    val paths: List<String>, val properties: List<String>, val conditions: List<Pair<String, String?>>,
) {
    companion object {
        private fun <T> freeze(values: List<T>): List<T> = Collections.unmodifiableList(ArrayList(values))
        fun derive(entries: SignatureEntries) = Targets(
            freeze(entries.paths.filter { it.confidence != Confidence.C }.map { it.path }),
            freeze(PropertyCollector.quickKeys(entries.properties).toList()),
            freeze(entries.properties.filterNot { it.keyPrefix.startsWith("init.svc.") }
                .map { it.keyPrefix to it.valueContains }),
        )
    }
}

/** Trusted publication only. Unsupported updates keep the legacy application running alone. */
internal class QuickPlan private constructor(val version: Long, val entries: SignatureEntries, val targets: Targets) {
    companion object {
        private val approved = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db)
        fun bind(db: SignatureDb, local: LocalAppLists): QuickPlan? {
            val current = local.collectorEntries(db)
            if (db.version != 26L || BundledRuleSet.ruleSet.version != 4L ||
                current.paths.filter { it.confidence != Confidence.C } !=
                approved.paths.filter { it.confidence != Confidence.C } ||
                current.properties != approved.properties) return null
            val frozen = SignatureEntries(
                paths = Collections.unmodifiableList(ArrayList(current.paths)),
                properties = Collections.unmodifiableList(ArrayList(current.properties)),
            )
            return QuickPlan(db.version, frozen, Targets.derive(frozen))
        }
    }

    class Store {
        private val active = AtomicReference<QuickPlan?>()
        fun publish(db: SignatureDb, lists: LocalAppLists) {
            active.set(bind(db, lists))
        }
        fun acquire() = checkNotNull(active.get()) { "No compatible snapshot" }
    }
}
