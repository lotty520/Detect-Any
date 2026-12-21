package com.detectany.core.rules

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import kotlin.test.Test
import kotlin.test.assertEquals

class RuleAttributionTest {
    private fun sample(id: String) =
        Finding(id, CollectorId.C5_APP_FINGERPRINT, Confidence.B, Finding.Category.ROOT_KERNEL, null, "")

    @Test fun longestPrefixAggregatesUniqueIdsIntoOneHit() {
        val input = listOf("app.ksunext", "app.ksunext", "app.ksunext.alt")
        val hit = RulesEngine(BundledRuleSet.ruleSet).evaluate(input.map(::sample)).single()
        assertEquals("rule.ksunext", hit.rule.id)
        assertEquals(listOf("app.ksunext", "app.ksunext.alt"), hit.matchedFindingRuleIds)
    }

    @Test fun equalLengthPrefersFrameworkThenDeclarationOrder() {
        val generic = RuleSet.RuleDef("generic", category = "ROOT_KERNEL", matchRuleIdPrefixes = listOf("app."))
        val first = generic.copy(id = "first", framework = "one")
        val second = generic.copy(id = "second", framework = "two")
        for (order in listOf(listOf(first, second), listOf(second, first))) {
            val rules = RulesEngine(RuleSet(1, listOf(generic) + order))
            assertEquals(order.first(), rules.evaluate(listOf(sample("app.example"))).single().rule)
        }
    }
}
