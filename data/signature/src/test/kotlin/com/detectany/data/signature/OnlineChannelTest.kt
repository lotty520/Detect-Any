package com.detectany.data.signature

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URI
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * P2-3 在线通道 host 测试：HttpServer 服务**真实签名**的更新信封，
 * OnlineChannel 拉取 → SignatureStore.apply 装载——在线轮询与手动导入共用同一验签管线。
 * 2026-12-15 起覆盖索引形态：设备只拉取高于自身版本的信封并按序补齐。
 */
class OnlineChannelTest {

    private lateinit var server: HttpServer
    private var port: Int = 0

    @BeforeTest
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        port = server.address.port
        server.start()
    }

    @AfterTest
    fun stop() {
        server.stop(0)
    }

    private fun signedEnvelope(): String {
        val kp = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        val db = BundledSignatureDb.db.copy(version = BundledSignatureDb.db.version + 1)
        val sig = Signature.getInstance("Ed25519").apply {
            initSign(kp.private)
            update(UpdateCodec.payloadBytes(db))
        }
        val envelope = SignedUpdate(
            version = db.version,
            payload = db,
            signatureBase64 = Base64.getEncoder().encodeToString(sig.sign()),
        )
        // 顺带把公钥挂到上下文供测试装配 store
        pubB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
        return kotlinx.serialization.json.Json.encodeToString(SignedUpdate.serializer(), envelope)
    }

    private var pubB64: String = ""

    @Test
    fun onlineFetchFeedsExistingVerifyPipeline() {
        val envelope = signedEnvelope()
        server.createContext("/update") { ex ->
            val bytes = envelope.toByteArray()
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
            ex.close()
        }
        val text = OnlineChannel.fetchUpdate("http://127.0.0.1:$port/update")
        val store = SignatureStore(verifier = SignatureVerifier(pubB64))
        val update = kotlinx.serialization.json.Json.decodeFromString(SignedUpdate.serializer(), text)
        val result = store.apply(update)
        assertTrue(result is ApplyResult.Applied, "在线拉取的信封应经既有验签管线装载: $result")
        assertEquals(BundledSignatureDb.db.version + 1, store.current().version)
    }

    @Test
    fun non2xxThrowsForCallerDegrade() {
        server.createContext("/gone") { ex ->
            ex.sendResponseHeaders(500, -1)
            ex.close()
        }
        assertFailsWith<IllegalArgumentException> {
            OnlineChannel.fetchUpdate("http://127.0.0.1:$port/gone")
        }
    }

    @Test
    fun oversizedEnvelopeRejected() {
        server.createContext("/big") { ex ->
            val bytes = ByteArray(OnlineChannel.MAX_ENVELOPE_BYTES + 1)
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
            ex.close()
        }
        assertFailsWith<IllegalArgumentException> {
            OnlineChannel.fetchUpdate("http://127.0.0.1:$port/big")
        }
    }

    // ---- 2026-12-15 审计返修：索引形态，按序补齐错过的增量 ----

    private class SigningKey(val pubB64: String, val priv: PrivateKey)

    private fun key(): SigningKey = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        .let { SigningKey(Base64.getEncoder().encodeToString(it.public.encoded), it.private) }

    /** 增量信封：只带一条路径条目，基线为 [baseVersion]。 */
    private fun delta(k: SigningKey, version: Long, baseVersion: Long): String {
        val db = SignatureDb(
            version = version,
            paths = listOf(SignatureDb.PathEntry("path.chain_$version", "/data/adb/chain_$version", null, "C", "ROOT_USERSPACE")),
        )
        val signature = Signature.getInstance("Ed25519").apply {
            initSign(k.priv)
            update(UpdateCodec.payloadBytes(db))
        }
        return UpdateCodec.json.encodeToString(
            SignedUpdate.serializer(),
            SignedUpdate(version, baseVersion, db, Base64.getEncoder().encodeToString(signature.sign())),
        )
    }

    private fun respond(ex: HttpExchange, status: Int, text: String) {
        if (text.isEmpty()) {
            ex.sendResponseHeaders(status, -1)
        } else {
            val bytes = text.toByteArray()
            ex.sendResponseHeaders(status, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        ex.close()
    }

    private fun decode(text: String): SignedUpdate = UpdateCodec.json.decodeFromString(SignedUpdate.serializer(), text)

    @Test
    fun documentIsEitherAnEnvelopeOrAnIndex() {
        val envelope = OnlineChannel.parseDocument(""" {"version":1,"payload":{}} """)
        assertTrue(envelope is OnlineChannel.Document.Envelope, "对象 = 单份信封（内容留待装载时校验）")
        assertTrue(OnlineChannel.parseDocument("[]") is OnlineChannel.Document.Index)
        val index = OnlineChannel.parseDocument("""[{"version":3,"url":"https://db.example.com/v3.json","note":"ignored"}]""")
        assertTrue(
            index is OnlineChannel.Document.Index && index.entries == listOf(OnlineChannel.IndexEntry(3, "https://db.example.com/v3.json")),
            index.toString(),
        )
        assertFailsWith<IllegalArgumentException> { OnlineChannel.parseDocument("garbage") }
    }

    @Test
    fun planKeepsOnlyNewerSameOriginEntriesInOrder() {
        val base = BundledSignatureDb.db.version
        val h = "https://db.example.com"
        val index = OnlineChannel.Document.Index(
            listOf(
                OnlineChannel.IndexEntry(base + 30, "$h/v30.json"),
                OnlineChannel.IndexEntry(base + 18, "$h/v18.json"),
                OnlineChannel.IndexEntry(base + 20, "$h/v20.json"),
                OnlineChannel.IndexEntry(base + 19, "https://evil.example.net/v19.json"), // 异源
                OnlineChannel.IndexEntry(base + 21, "http://db.example.com/v21.json"), // 降级
                OnlineChannel.IndexEntry(base + 22, "$h:8443/v22.json"), // 端口不同
                OnlineChannel.IndexEntry(base + 23, "https://user@db.example.com/v23.json"), // 带凭据
                OnlineChannel.IndexEntry(base + 24, "not a url"),
                OnlineChannel.IndexEntry(base + 20, "$h/v20-dup.json"), // 重复版本：取先出现的
                OnlineChannel.IndexEntry(base, "$h/v-base.json"), // 不高于当前版本
            ),
        )
        val plan = OnlineChannel.planFrom(index, base, URI("$h/index.json"))
        // 升序；异源 / 降级 / 异端口 / 带凭据 / 解析不了 / 不高于当前版本的条目都被丢弃；重复版本取先出现的
        assertEquals(listOf("$h/v18.json", "$h/v20.json", "$h/v30.json"), plan.map { it.toString() })
        // 缺省端口与显式 443 视为同源
        val withPort = OnlineChannel.Document.Index(listOf(OnlineChannel.IndexEntry(2, "https://db.example.com:443/v2.json")))
        assertEquals(listOf("https://db.example.com:443/v2.json"), OnlineChannel.planFrom(withPort, 1L, URI("$h/index.json")).map { it.toString() })
    }

    @Test
    fun planIsCappedPerRefresh() {
        val index = OnlineChannel.Document.Index((1..40).map { OnlineChannel.IndexEntry(it.toLong(), "https://db.example.com/v$it.json") })
        val plan = OnlineChannel.planFrom(index, 0L, URI("https://db.example.com/index.json"))
        assertEquals(OnlineChannel.MAX_ENVELOPES_PER_REFRESH, plan.size)
        assertEquals("/v1.json", plan.first().path)
        assertEquals("/v${OnlineChannel.MAX_ENVELOPES_PER_REFRESH}.json", plan.last().path)
    }

    @Test
    fun deviceBehindSeveralVersionsCatchesUpThroughTheIndex() {
        // 设备已有 v+1；索引列出 v+1..v+3 → 只拉 v+2、v+3，按序装载后到 v+3
        val k = key()
        val base = BundledSignatureDb.db.version
        val origin = "http://127.0.0.1:$port"
        val entries = (1..3).joinToString(",") { """{"version":${base + it},"url":"$origin/db/${base + it}"}""" }
        server.createContext("/index") { ex -> respond(ex, 200, "[$entries]") }
        for (v in 1..3) {
            val text = delta(k, base + v, base + v - 1)
            server.createContext("/db/${base + v}") { ex -> respond(ex, 200, text) }
        }

        val store = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        assertTrue(store.apply(decode(delta(k, base + 1, base))) is ApplyResult.Applied, "设备已有 v+1")

        val document = OnlineChannel.parseDocument(OnlineChannel.fetchText("$origin/index", OnlineChannel.MAX_INDEX_BYTES))
        assertTrue(document is OnlineChannel.Document.Index, document.toString())
        val requested = mutableListOf<String>()
        val chain = OnlineChannel.fetchChain(document as OnlineChannel.Document.Index, store.current().version, URI("$origin/index")) { uri, maxBytes ->
            requested += uri.path.orEmpty()
            OnlineChannel.fetchText(uri.toString(), maxBytes)
        }
        assertEquals(listOf("/db/${base + 2}", "/db/${base + 3}"), requested, "只拉缺失的，按版本升序")
        assertNull(chain.failure)
        for (text in chain.envelopes) {
            assertTrue(store.apply(decode(text)) is ApplyResult.Applied, "补拉的增量必须能接上设备已有的版本")
        }
        assertEquals(base + 3, store.current().version)
    }

    @Test
    fun chainFetchStopsAtTheFirstFailureKeepingEarlierEnvelopes() {
        val base = BundledSignatureDb.db.version
        val origin = "http://127.0.0.1:$port"
        val envelope = delta(key(), base + 1, base)
        server.createContext("/ok") { ex -> respond(ex, 200, envelope) }
        server.createContext("/gone") { ex -> respond(ex, 500, "") }
        val index = OnlineChannel.Document.Index(
            listOf(
                OnlineChannel.IndexEntry(base + 1, "$origin/ok"),
                OnlineChannel.IndexEntry(base + 2, "$origin/gone"),
                OnlineChannel.IndexEntry(base + 3, "$origin/never-reached"),
            ),
        )
        val chain = OnlineChannel.fetchChain(index, base, URI("$origin/index"))
        assertEquals(listOf(envelope), chain.envelopes)
        assertTrue(chain.failure.orEmpty().contains("/gone"), chain.failure)
    }
}
