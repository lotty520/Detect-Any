package com.detectany.data.signature

import com.detectany.compat.platform.net.SecureChannel
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URL

/**
 * P2-3 在线通道（2026-11-16）：签名热更新的在线拉取器。
 * 仅负责「取文本」；验签/装载沿用 SignedUpdate + SignatureStore.apply 与手动导入同一管线。
 * 信封 ≤200KB（SignedUpdate 契约上限）。
 *
 * 2026-12-14 审计修复：原实现用 HttpURLConnection + InputStream.readNBytes(int)（API 33 才有），
 * 且 app 未声明 INTERNET——在线通道在产品内从未成功过。现经 [SecureChannel.getText]
 * （minSdk 24 安全的有界读取）。
 *
 * 2026-12-15 审计返修（按序补齐）：此前地址只指向单份信封，设备一旦错过中间几版增量（新装机、
 * 长期离线），最新增量就因基线不匹配被拒，直到发布方发一次全量。现在地址还可以指向**索引**
 * （按版本列出各信封的地址），设备只拉取高于自身版本的信封并逐份验签装载。
 */
object OnlineChannel {

    private const val CONNECT_TIMEOUT_MS = 5_000L
    private const val READ_TIMEOUT_MS = 10_000L
    const val MAX_ENVELOPE_BYTES: Int = 200 * 1024

    /** 索引上限：每条几十字节，64KB 足够列上千个版本。 */
    const val MAX_INDEX_BYTES: Int = 64 * 1024

    /**
     * 单次刷新最多补装的信封数：落后很多版时分几次进程启动追平；
     * 也是被恶意索引拖住的上限（每份至多 200KB / 连接 5s）。
     */
    const val MAX_ENVELOPES_PER_REFRESH: Int = 32

    /** 在线文档：单份信封（JSON 对象）或索引（JSON 数组）。 */
    sealed interface Document {
        data class Envelope(val json: String) : Document
        data class Index(val entries: List<IndexEntry>) : Document
    }

    /** 索引的一条：某版本信封的地址。索引不可信——只决定去哪里取信封，信封仍各自验签。 */
    @Serializable
    data class IndexEntry(val version: Long, val url: String)

    /** 按序补齐的结果：[envelopes] 已按应用顺序取到；[failure] 非 null = 中途有一份取不到，其后未取。 */
    data class ChainFetch(val envelopes: List<String>, val failure: String? = null)

    /**
     * 缺省传输：平台信任库、不 pinning——信封由 ed25519 端到端验签，TLS 在此只保护可用性
     * （伪造/篡改的信封过不了 SignatureStore.apply；重放被版本单调检查拒绝）。
     * 更新主机自有 CA 或需要锁定时，传入 [SecureChannel.platformPinned]。
     */
    private val transport: SecureChannel by lazy {
        SecureChannel.platformPinned(pins = emptyMap(), connectTimeoutMs = CONNECT_TIMEOUT_MS, readTimeoutMs = READ_TIMEOUT_MS)
    }

    /** 索引解析用：容忍发布方在条目上附加的无关字段（索引本就不可信，严格与否不影响安全性）。 */
    private val indexJson = Json { ignoreUnknownKeys = true }

    /** 拉取更新信封文本；非 2xx / 超时 / 超 200KB → 异常。 */
    fun fetchUpdate(url: String, channel: SecureChannel = transport): String =
        channel.getText(URL(url), accept = "application/json", maxBodyBytes = MAX_ENVELOPE_BYTES).text

    /** 拉取任意一段有界文本（索引 / 信封共用）；非 2xx / 超时 / 超限 → 异常。 */
    fun fetchText(url: String, maxBodyBytes: Int = MAX_ENVELOPE_BYTES): String =
        transport.getText(URL(url), accept = "application/json", maxBodyBytes = maxBodyBytes).text

    /** 在线文档要么是单份信封（对象），要么是索引（数组）；其余形态 → 异常。 */
    fun parseDocument(text: String): Document = when (text.trimStart().firstOrNull()) {
        '{' -> Document.Envelope(text)
        '[' -> Document.Index(indexJson.decodeFromString(ListSerializer(IndexEntry.serializer()), text))
        else -> throw IllegalArgumentException("update document is neither an envelope nor an index")
    }

    /**
     * 从索引里挑出 (currentVersion, …] 需要按序拉取的信封地址：升序、按版本去重、与索引同源、限量。
     * 不同源 / 解析不了的条目直接丢弃——其后的信封若以它为基线，装载时会因基线不匹配被拒并留下日志。
     */
    fun planFrom(index: Document.Index, currentVersion: Long, indexUrl: URI): List<URI> =
        index.entries.asSequence()
            .mapNotNull { entry ->
                val uri = runCatching { URI(entry.url.trim()) }.getOrNull() ?: return@mapNotNull null
                if (uri.userInfo != null || !sameOrigin(indexUrl, uri)) null else entry.version to uri
            }
            .filter { it.first > currentVersion }
            .sortedBy { it.first }
            .distinctBy { it.first }
            .take(MAX_ENVELOPES_PER_REFRESH)
            .map { it.second }
            .toList()

    /**
     * 按序拉取计划内的信封。任一份取不到即停：返回此前已取到的（已按序，可逐份装载）与失败原因。
     * [fetch]：(地址, 字节上限) → 文本；生产用 [fetchText]，测试注入桩。
     */
    fun fetchChain(
        index: Document.Index,
        currentVersion: Long,
        indexUrl: URI,
        fetch: (URI, Int) -> String = { uri, maxBytes -> fetchText(uri.toString(), maxBytes) },
    ): ChainFetch {
        val texts = mutableListOf<String>()
        for (uri in planFrom(index, currentVersion, indexUrl)) {
            val text = runCatching { fetch(uri, MAX_ENVELOPE_BYTES) }
                .getOrElse { return ChainFetch(texts.toList(), "${uri.path}: ${it.javaClass.simpleName}") }
            texts += text
        }
        return ChainFetch(texts.toList())
    }

    /** 同源 = 协议、主机、端口一致（缺省端口按协议补齐）。 */
    fun sameOrigin(a: URI, b: URI): Boolean =
        a.scheme.equals(b.scheme, ignoreCase = true) &&
            a.host.equals(b.host, ignoreCase = true) &&
            effectivePort(a) == effectivePort(b)

    private fun effectivePort(uri: URI): Int =
        if (uri.port != -1) uri.port else when (uri.scheme?.lowercase()) {
            "https" -> 443
            "http" -> 80
            else -> -1
        }
}
