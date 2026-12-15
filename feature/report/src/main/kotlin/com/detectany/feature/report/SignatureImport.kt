package com.detectany.feature.report

import com.detectany.data.signature.ApplyResult
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureStore
import com.detectany.data.signature.SignedUpdate
import kotlinx.serialization.json.Json

/**
 * 特征文件手动导入（任务 7.3）：通道无关——同一 SignatureStore.apply 验证/装载/生效路径，
 * 与在线更新完全等价。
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
     * 按序装载一批信封（在线通道补齐错过的增量）：逐份走同一验证/装载路径，前一份装载成功后才轮到
     * 下一份。遇拒即停——其后的信封以它为基线，继续装载只会连环被拒。
     * 调用方 MUST 只对 [Outcome.appliedVersions] 对应的前几份做持久化。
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
