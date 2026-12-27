package com.detectany.app

import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.engine.MemoryAdmission
import com.detectany.engine.MemoryFacts
import com.detectany.engine.MemoryStrategy
import com.detectany.protocol.memorytrial.Label
import com.detectany.protocol.memorytrial.MemorySample
import com.detectany.protocol.memorytrial.Role
import com.detectany.protocol.memorytrial.Source
import com.detectany.protocol.memorytrial.Visibility

internal object MemoryTrial {
    fun encode(round: MemoryMapCollector.Observed): ByteArray {
        val facts = checkNotNull(round.observation)
        val sample = MemorySample.newBuilder().setVersion(1).setVisibility(Visibility.valueOf(facts.visibility.name))
            .setMappings(facts.mappings).setExecAnon(facts.execAnon).setSmapsRead(facts.smapsRead)
            .setLoaders(facts.loaders).setDirty(facts.dirty).setDescriptors(facts.descriptors)
            .setUncovered(facts.uncovered).setReviewed(facts.reviewed).setTarget(facts.target)
        for (label in facts.labels) {
            sample.addLabels(Label.newBuilder().setBacking(label.backing).setFragment(label.fragment))
        }
        for (source in facts.sources) {
            sample.addSources(Source.newBuilder().setRole(Role.valueOf(source.role.name)).setRoot(source.root))
        }
        return sample.build().toByteArray().also { check(it.size <= 1024) }
    }

    fun compare(bytes: ByteArray, legacy: CollectorResult): MemoryFacts {
        val facts = MemoryAdmission.validate(bytes)
        val result = MemoryStrategy.evaluate(facts)
        check(legacy.collector == CollectorId.C6_MEMORY_MAP && legacy.status.name == result.status.name)
        if (result.status != MemoryStrategy.Status.BLOCKED) {
            check(legacy.meta["mappings"] == facts.mappings.toString())
            check(legacy.meta["execAnon"] == facts.execAnon.toString())
            val expected = when (facts.visibility) {
                MemoryFacts.Visibility.VISIBLE -> "1"
                MemoryFacts.Visibility.INVISIBLE -> "0"
                MemoryFacts.Visibility.UNAVAILABLE -> "-1"
                else -> error("Unexpected visibility")
            }
            check(legacy.meta["rwxVisibility"] == expected)
        }
        check(legacy.findings.size == result.matches.size)
        result.matches.forEachIndexed { index, match ->
            val old = legacy.findings[index]
            check(old.collector == legacy.collector && old.ruleId == match.id && old.confidence.name == match.grade &&
                old.category.name == match.category && old.framework == match.framework) {
                "C6 finding differs at index $index"
            }
        }
        return facts
    }
}
