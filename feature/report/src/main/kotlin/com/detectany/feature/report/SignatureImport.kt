package com.detectany.feature.report

import com.detectany.data.signature.ApplyResult
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureStore
import com.detectany.data.signature.SignedUpdate
import kotlinx.serialization.json.Json

/**
 * Manual and online imports use the same validation path.
 */
class SignatureImport(private val store: SignatureStore) {

    fun import(jsonText: String): Result = runCatching {
        val update = BundledSignatureDb.json.decodeFromString(SignedUpdate.serializer(), jsonText)
        when (val r = store.apply(update)) {
            is ApplyResult.Applied -> Result.Applied(update.version)
            is ApplyResult.Rejected -> Result.Rejected(r.reason)
        }
    }.getOrElse { Result.Rejected("malformed update file: ${it.message ?: it.javaClass.simpleName}") }

    /**
     * Apply consecutive envelopes in order. Persist only the successfully loaded prefix.
     */
    fun importAll(jsonTexts: List<String>): Outcome {
        val applied = mutableListOf<Long>()
        var stopReason: String? = null
        for (text in jsonTexts) {
            when (val r = import(text)) {
                is Result.Applied -> applied += r.version
                is Result.Rejected -> {
                    stopReason = r.reason
                    return Outcome(applied.toList(), stopReason)
                }
            }
        }
        return Outcome(applied.toList())
    }

    data class Outcome(val appliedVersions: List<Long>, val stopReason: String? = null)

    sealed interface Result {
        data class Applied(val version: Long) : Result
        data class Rejected(val reason: String) : Result
    }
}
