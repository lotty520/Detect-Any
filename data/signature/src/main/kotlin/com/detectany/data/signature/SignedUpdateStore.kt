package com.detectany.data.signature

import kotlinx.serialization.builtins.ListSerializer
import java.io.File

/**
 * 已应用更新信封的持久化（2026-12-14 审计修复；2026-12-15 审计返修：信封链）。
 *
 * 落盘的是**按应用顺序排列的信封链**，不是最后一份信封。增量信封只含相对其基线的条目：只存
 * 最后一份的话，重启后它对着内置基线重验必然「delta base mismatch」——此前应用的增量全部丢失，
 * 静默回退内置基线。进程重启才需要它：SignatureStore 只在内存，不落盘即「装一次丢一次」。
 *
 * 信任模型：磁盘文件不可信（app 私有目录对 root 可写）。装载 MUST 把每份信封交回
 * SignatureStore.apply 全量重验（大小 / ed25519 签名 / 版本单调 / 增量基线）并按序回放：
 * - 重验通过 → 装载；
 * - 内置基线已含（app 升版）→ 丢弃该份，其余照常；
 * - 不合规 → 该份及其后全部作废（后者建立在前者之上），文件改写为存活的前缀；
 * - 通道不可用（未配置 / 公钥不可用）→ 无从判定，原样保留，等后续版本装配公钥后恢复。
 * 残余边界：root 可删除该文件（回退基线），或把链截短成一段更旧但签名有效的序列
 * （版本仍须高于内置基线）。
 */
class SignedUpdateStore(
    private val file: File,
    /** 单份信封上限（与 SignatureStore 的增量上限一致）。 */
    private val maxEnvelopeBytes: Int = OnlineChannel.MAX_ENVELOPE_BYTES,
    /** 整文件读盘上限：链含多份信封；同时抵御 root 植入的超大文件。 */
    private val maxFileBytes: Int = DEFAULT_MAX_FILE_BYTES,
) {

    sealed interface Loaded {
        /** 重验通过并已装载。[note] 非 null = 链中途断裂，其后信封已丢弃。 */
        data class Applied(val version: Long, val note: String? = null) : Loaded

        /** 文件存在但未装载。[reason] 说明原因；不合规的内容已清理（通道不可用时原样保留）。 */
        data class Ignored(val reason: String) : Loaded

        /** 无持久化信封 */
        object Absent : Loaded
    }

    /** 读盘 → 逐份 [store].apply 全量重验并按序回放。永不抛出。 */
    fun load(store: SignatureStore): Loaded {
        val chain = when (val read = readChain()) {
            ReadResult.Missing -> return Loaded.Absent
            is ReadResult.Corrupt -> {
                clear()
                return Loaded.Ignored(read.detail)
            }
            is ReadResult.Chain -> read.envelopes
        }
        if (chain.isEmpty()) {
            clear()
            return Loaded.Absent
        }

        val replay = replay(store, chain)
        if (replay.channelUnavailableReason != null) return Loaded.Ignored(replay.channelUnavailableReason)

        // 回放丢弃了部分信封 → 以存活的前缀为准；全丢 → 清盘（不得每次启动反复重验）
        if (replay.survived.size != chain.size) {
            if (replay.survived.isEmpty()) clear() else runCatching { writeChain(replay.survived) }
        }
        val lastApplied = replay.lastAppliedVersion
        return if (lastApplied != null) {
            Loaded.Applied(lastApplied, replay.breakReason)
        } else {
            Loaded.Ignored(replay.breakReason ?: "already included in the bundled baseline")
        }
    }

    private data class Replay(
        /** 重验通过的信封（保持原顺序）。 */
        val survived: List<SignedUpdate>,
        val lastAppliedVersion: Long?,
        /** 链断裂原因（首个不合规信封）；null = 未断裂。 */
        val breakReason: String?,
        /** 非 null = 通道不可用：无法判定，调用方不得处置文件。 */
        val channelUnavailableReason: String? = null,
    )

    private fun replay(store: SignatureStore, chain: List<SignedUpdate>): Replay {
        val survived = ArrayList<SignedUpdate>(chain.size)
        var lastApplied: Long? = null
        for (envelope in chain) {
            val outcome = runCatching { store.apply(envelope) }.getOrElse {
                ApplyResult.Rejected("malformed envelope: ${it.message ?: it.javaClass.simpleName}", store.current())
            }
            when (outcome) {
                is ApplyResult.Applied -> {
                    survived += envelope
                    lastApplied = outcome.db.version
                }
                is ApplyResult.Rejected -> when (outcome.kind) {
                    // app 升版后内置基线已含：丢弃这一份，链上其余照常
                    Rejection.ALREADY_INCLUDED -> Unit
                    Rejection.CHANNEL_UNAVAILABLE -> return Replay(survived, lastApplied, null, outcome.reason)
                    // 其后信封建立在不合规信封之上：一并作废
                    Rejection.CONTENT -> return Replay(survived, lastApplied, "chain truncated at v${envelope.version}: ${outcome.reason}")
                }
            }
        }
        return Replay(survived, lastApplied, null)
    }

    /**
     * 把刚经验签装载的信封追加到链尾并原子落盘（tmp + rename）。
     * 调用方 MUST 只在 store.apply 成功后、且与之同锁调用：apply 与 save 之间若插入另一次 apply，
     * 链序就与实际应用序不一致，重启回放即断链。非法或超限正文不落盘。
     */
    @Synchronized
    fun save(jsonText: String) {
        runCatching {
            if (jsonText.toByteArray(Charsets.UTF_8).size > maxEnvelopeBytes) return@runCatching
            val envelope = runCatching { decodeEnvelope(jsonText) }.getOrNull() ?: return@runCatching
            val persisted = (readChain() as? ReadResult.Chain)?.envelopes.orEmpty()
            writeChain(compact(persisted + envelope))
        }
    }

    fun clear() {
        runCatching { file.delete() }
    }

    /** 自最后一份全量信封起保留：全量信封整体替换特征库，其前的增量不再影响结果。 */
    internal fun compact(chain: List<SignedUpdate>): List<SignedUpdate> {
        val lastFull = chain.indexOfLast { it.baseVersion == null }
        return if (lastFull <= 0) chain else chain.subList(lastFull, chain.size)
    }

    private sealed interface ReadResult {
        object Missing : ReadResult
        data class Corrupt(val detail: String) : ReadResult
        data class Chain(val envelopes: List<SignedUpdate>) : ReadResult
    }

    private fun readChain(): ReadResult = runCatching {
        if (!file.isFile) return ReadResult.Missing
        val length = file.length()
        if (length <= 0) return ReadResult.Missing
        if (length > maxFileBytes) return ReadResult.Corrupt("persisted signature updates exceed $maxFileBytes bytes")
        val text = file.readText(Charsets.UTF_8)
        if (text.isBlank()) return ReadResult.Missing
        ReadResult.Chain(decodeChain(text))
    }.getOrElse { ReadResult.Corrupt("malformed envelope store: ${it.message?.take(80) ?: it.javaClass.simpleName}") }

    private fun writeChain(chain: List<SignedUpdate>) {
        val bytes = encodeChain(chain).toByteArray(Charsets.UTF_8)
        val dir = file.absoluteFile.parentFile
        if (dir != null && !dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return
        val tmp = File(dir, file.name + ".tmp")
        try {
            tmp.writeBytes(bytes)
            if (!tmp.renameTo(file)) tmp.delete()
        } catch (e: java.io.IOException) {
            tmp.delete()
        }
    }

    private val chainSerializer = ListSerializer(SignedUpdate.serializer())

    private fun decodeChain(text: String): List<SignedUpdate> = UpdateCodec.json.decodeFromString(chainSerializer, text)

    private fun decodeEnvelope(text: String): SignedUpdate = UpdateCodec.json.decodeFromString(SignedUpdate.serializer(), text)

    private fun encodeChain(chain: List<SignedUpdate>): String = UpdateCodec.json.encodeToString(chainSerializer, chain)

    companion object {
        const val DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024
    }
}
