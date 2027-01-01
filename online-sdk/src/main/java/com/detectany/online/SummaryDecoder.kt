package com.detectany.online

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Closed, compact JSON for one explicitly selected protocol. Never return untrusted JSON to the caller. */
internal object SummaryDecoder {
    private fun JsonObject.text(key: String): String {
        val value = this[key]
        require(value is JsonPrimitive && value.isString)
        return value.content
    }

    private fun JsonObject.number(key: String): Int {
        val value = this[key]
        require(value is JsonPrimitive && !value.isString)
        return value.content.toInt().also { require(it.toString() == value.content) }
    }

    @JvmStatic
    fun candidate(json: String, expectedId: ByteArray, tier: OnlineSdk.Tier, coverage: OnlineSdk.Coverage): OnlineSdk.Result {
        val version = com.detectany.sources.SourceFrame.VERSION
        // The only array allowed is the list of category names.
        require(json.length in 1..OnlineTransport.MAX_SUMMARY_BYTES &&
            json.count { it == '{' } <= 3 && json.count { it == '[' } <= 1)
        val root = Json.parseToJsonElement(json)
        // A duplicate key cannot survive a compact round trip.
        require(root is JsonObject && root.toString() == json)
        val id = root.text("scanId")
        val expected = expectedId.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
        require(expectedId.size == 16 && id == expected && root.text("tier") == tier.name)
        require(root.number("outputVersion") == version)
        require(root.number("plan") == com.detectany.sources.SourceFrame.PLAN)
        val decision = OnlineSdk.Decision.valueOf(root.text("decision"))
        val policyCoverage = OnlineSdk.PolicyCoverage.valueOf(root.text("policyCoverage"))
        val counts = root["coverage"]
        require(counts is JsonObject && counts.size == 6 &&
            counts.number("planned") == coverage.planned && counts.number("complete") == coverage.complete &&
            counts.number("partial") == coverage.partial && counts.number("restricted") == coverage.restricted &&
            counts.number("unavailable") == coverage.unavailable && counts.number("unconfigured") == coverage.unconfigured)
        val proof = if (tier == OnlineSdk.Tier.L3) OnlineSdk.Proof.valueOf(root.text("proof")) else null
        if (proof != null && proof != OnlineSdk.Proof.VERIFIED) {
            require(policyCoverage != OnlineSdk.PolicyCoverage.COMPLETE)
        }
        if (policyCoverage == OnlineSdk.PolicyCoverage.COMPLETE) {
            require(coverage.complete == coverage.planned)
        }
        val fields = if (proof == null) 7 else 8
        val risk = if (decision == OnlineSdk.Decision.DECIDED) {
            val value = root["risk"]
            require(root.size == fields + 1 && value is JsonObject)
            val score = value.number("score")
            require(score in 0..100)
            val conclusive = when (value["conclusive"]) {
                JsonPrimitive(true) -> true
                JsonPrimitive(false) -> false
                else -> throw IllegalArgumentException()
            }
            val rating = if ("rating" in value) OnlineSdk.Rating.valueOf(value.text("rating")) else null
            if (rating == OnlineSdk.Rating.LOW) require(policyCoverage == OnlineSdk.PolicyCoverage.COMPLETE)
            require(value.size == if (rating == null) 3 else 4)
            val names = value["categories"]
            require(names is JsonArray && names.size <= OnlineSdk.RiskCategory.values().size)
            val categories = names.map {
                require(it is JsonPrimitive && it.isString)
                OnlineSdk.RiskCategory.valueOf(it.content)
            }
            require(categories.zipWithNext().all { (a, b) -> a.name < b.name })
            OnlineSdk.Risk(score, conclusive, rating, categories)
        } else {
            require(root.size == fields)
            null
        }
        return OnlineSdk.Result(id, tier, decision, policyCoverage, coverage, risk, proof, version)
    }
}
