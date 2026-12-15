package com.detectany.data.signature

import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encodeToString
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * 2026-12-14 审计修复：已应用信封的持久化。
 * 磁盘不可信（app 私有目录对 root 可写）——装载必须回到 SignatureStore.apply 全量重验。
 * 2026-12-15 审计返修：落盘的是按序回放的信封链（单存最后一份时增量链重启即断）。
 */
class SignedUpdateStoreTest {

    private lateinit var dir: File
    private val base: Long get() = BundledSignatureDb.db.version

    @BeforeTest
    fun mk() {
        dir = Files.createTempDirectory("da-sigstore-").toFile()
    }

    @AfterTest
    fun rm() {
        dir.deleteRecursively()
    }

    private class Key(val pubB64: String, val priv: PrivateKey)

    /** 签名密钥对由桌面 JDK 生成——与被测的 BouncyCastle 验签路径相互独立。 */
    private fun key(): Key {
        val kp = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        return Key(Base64.getEncoder().encodeToString(kp.public.encoded), kp.private)
    }

    private fun signed(k: Key, update: SignedUpdate): String {
        val signature = Signature.getInstance("Ed25519").apply {
            initSign(k.priv)
            update(UpdateCodec.payloadBytes(update.payload))
        }
        val envelope = update.copy(signatureBase64 = Base64.getEncoder().encodeToString(signature.sign()))
        return UpdateCodec.json.encodeToString(SignedUpdate.serializer(), envelope)
    }

    /** 全量信封：整库换成指定版本。 */
    private fun envelope(k: Key, version: Long = base + 1): String =
        signed(k, SignedUpdate(version, null, BundledSignatureDb.db.copy(version = version), ""))

    /** 增量信封：只带一条路径条目。 */
    private fun delta(k: Key, version: Long, baseVersion: Long, marker: String): String {
        val db = SignatureDb(
            version = version,
            paths = listOf(SignatureDb.PathEntry("path.$marker", "/data/adb/$marker", null, "C", "ROOT_USERSPACE")),
        )
        return signed(k, SignedUpdate(version, baseVersion, db, ""))
    }

    private fun decode(text: String): SignedUpdate = UpdateCodec.json.decodeFromString(SignedUpdate.serializer(), text)

    private fun file() = File(dir, "signature/update.json")
    private fun store(maxFileBytes: Int = SignedUpdateStore.DEFAULT_MAX_FILE_BYTES) =
        SignedUpdateStore(file(), maxFileBytes = maxFileBytes)

    private fun persistedChain(): List<SignedUpdate> =
        UpdateCodec.json.decodeFromString(ListSerializer(SignedUpdate.serializer()), file().readText())

    /** 绕过 save 直接落文件（构造损坏 / 旧格式的内容）。 */
    private fun writeRaw(text: String) {
        file().apply { parentFile?.mkdirs() }.writeText(text)
    }

    private fun hasPath(db: SignatureDb, id: String) = db.paths.any { it.id == id }

    @Test
    fun appliedUpdateSurvivesRestartThroughFullReverification() {
        val k = key()
        val persisted = store()
        val first = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        assertEquals(SignedUpdateStore.Loaded.Absent, persisted.load(first))

        // 第一次运行：导入成功 → 落盘
        val text = envelope(k)
        assertTrue(first.apply(decode(text)) is ApplyResult.Applied)
        persisted.save(text)

        // 重启：全新 store + 全新验签器，仅凭磁盘文件 + 内置基线恢复
        val second = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = persisted.load(second)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 1, loaded.toString())
        assertEquals(base + 1, second.current().version)
        assertFalse(File(dir, "signature/update.json.tmp").exists(), "原子写不残留 tmp")
    }

    @Test
    fun chainedDeltasSurviveRestart() {
        // 只落盘最后一份信封时：重启后 v+2 对着内置基线重验 → delta base mismatch → 被拒并清盘，
        // v+1 的条目一并丢失，静默回退内置基线
        val k = key()
        val persisted = store()
        val first = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val chain = listOf(
            delta(k, base + 1, base, "chain_one"),
            delta(k, base + 2, base + 1, "chain_two"),
        )
        chain.forEach { text ->
            assertTrue(first.apply(decode(text)) is ApplyResult.Applied)
            persisted.save(text)
        }

        val second = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = persisted.load(second)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 2, loaded.toString())
        assertEquals(null, (loaded as SignedUpdateStore.Loaded.Applied).note)
        assertTrue(hasPath(second.current(), "path.chain_one"), "链上较早的增量不得丢失")
        assertTrue(hasPath(second.current(), "path.chain_two"))
    }

    @Test
    fun appUpgradeThatBundlesAnAppliedDeltaSkipsItAndKeepsTheRest() {
        // 落盘链：v+1（基线 base）、v+2（基线 v+1）；新版本 app 的内置基线已是 v+1
        val k = key()
        val d1 = delta(k, base + 1, base, "chain_one")
        store().save(d1)
        store().save(delta(k, base + 2, base + 1, "chain_two"))
        val upgradedBundled = SignatureStore().let { it.merge(BundledSignatureDb.db, decode(d1).payload, base + 1) }

        val fresh = SignatureStore(initial = upgradedBundled, verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 2, loaded.toString())
        assertTrue(hasPath(fresh.current(), "path.chain_two"))
        assertEquals(listOf(base + 2L), persistedChain().map { it.version }, "内置基线已含的 v+1 从链中移除")
    }

    @Test
    fun appUpgradePastTheWholeChainClearsIt() {
        val k = key()
        store().save(envelope(k, base + 1))
        val upgradedBundled = BundledSignatureDb.db.copy(version = base + 1)

        val fresh = SignatureStore(initial = upgradedBundled, verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Ignored && loaded.reason.contains("already included"), loaded.toString())
        assertEquals(base + 1, fresh.current().version)
        assertFalse(file().exists(), "整条链都被内置基线包含 → 清盘")
    }

    @Test
    fun brokenEnvelopeTruncatesTheRestOfTheChain() {
        val k = key()
        store().save(delta(k, base + 1, base, "chain_one"))
        store().save(delta(k, base + 2, base + 1, "chain_two").replace("chain_two", "chain_two_tampered"))
        store().save(delta(k, base + 3, base + 2, "chain_three"))

        val fresh = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 1, loaded.toString())
        val note = (loaded as SignedUpdateStore.Loaded.Applied).note
        assertTrue(note.orEmpty().contains("truncated at v${base + 2}"), note)
        assertFalse(hasPath(fresh.current(), "path.chain_three"), "建立在不合规信封之上的增量一并作废")
        assertEquals(listOf(base + 1L), persistedChain().map { it.version }, "落盘内容改写为存活的前缀")
    }

    @Test
    fun tamperedFileIsRejectedAndCleared() {
        val k = key()
        store().save(envelope(k))
        val f = file()
        val original = f.readText()
        val marker = original.indexOf("magisk")
        assertTrue(marker >= 0, "信封内应含可篡改的条目文本")
        f.writeText(original.replaceRange(marker, marker + "magisk".length, "magisk-tampered"))

        val fresh = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Ignored && loaded.reason.contains("signature"), loaded.toString())
        assertEquals(base, fresh.current().version, "回退内置基线")
        assertFalse(f.exists(), "不合规的信封必须清除，不得每次启动反复重验")
    }

    @Test
    fun inflatedOuterVersionInFileIsRejectedAndCleared() {
        // 改大外层 version（签名不覆盖该字段）以图锁死后续更新——必须被拒
        val k = key()
        store().save(envelope(k))
        val f = file()
        val original = f.readText()
        val bumped = original.replaceFirst("\"version\":${base + 1}", "\"version\":${1L shl 40}")
        assertTrue(bumped != original, "应定位到信封 version 字段")
        f.writeText(bumped)

        val fresh = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Ignored, loaded.toString())
        assertEquals(base, fresh.current().version)
        assertFalse(f.exists())
    }

    @Test
    fun envelopeSignedByOtherKeyIsRejected() {
        store().save(envelope(key()))
        val fresh = SignatureStore(verifier = SignatureVerifier(key().pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Ignored && loaded.reason.contains("signature"), loaded.toString())
        assertEquals(base, fresh.current().version)
    }

    @Test
    fun unavailableChannelKeepsThePersistedChain() {
        // 未配置公钥 / 公钥不可用：无从判定文件合规性——原样保留，等后续版本装配后恢复。
        // 此前一律清盘：漏配公钥的发布构建会让全部设备丢掉已应用的更新。
        val k = key()
        store().save(envelope(k))
        val original = file().readText()

        val unconfigured = SignatureStore(verifier = null)
        val a = store().load(unconfigured)
        assertTrue(a is SignedUpdateStore.Loaded.Ignored && a.reason.contains("not configured"), a.toString())
        assertEquals(original, file().readText(), "通道未配置不得动文件")
        assertEquals(base, unconfigured.current().version, "但也不装载")

        // 公钥配置了但不可用：原因必须独立于「未配置」
        val reason = "update channel unavailable: DA_SIGNATURE_PUBKEY_B64 is not a valid Ed25519 public key"
        val unusable = SignatureStore(verifier = null, channelUnavailableReason = reason)
        val b = store().load(unusable)
        assertTrue(b is SignedUpdateStore.Loaded.Ignored && b.reason == reason, b.toString())
        assertEquals(original, file().readText())
        assertEquals(base, unusable.current().version)
    }

    @Test
    fun onlyEnvelopesSinceTheLastFullOneStayPersisted() {
        // 全量信封整体替换特征库：其前的增量不再影响结果，落盘时丢弃以免链无限增长
        val k = key()
        val persisted = store()
        persisted.save(delta(k, base + 1, base, "chain_one"))
        persisted.save(delta(k, base + 2, base + 1, "chain_two"))
        persisted.save(envelope(k, base + 3))
        persisted.save(delta(k, base + 4, base + 3, "chain_four"))
        assertEquals(listOf(base + 3L, base + 4L), persistedChain().map { it.version })

        val fresh = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = persisted.load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 4, loaded.toString())
        assertTrue(hasPath(fresh.current(), "path.chain_four"))
    }

    @Test
    fun corruptAndUnreadableStoreFilesAreCleared() {
        val k = key()
        val fresh = { SignatureStore(verifier = SignatureVerifier(k.pubB64)) }

        // 单对象旧格式：不是链 → 整体不可判定
        writeRaw(envelope(k))
        val legacy = store().load(fresh())
        assertTrue(legacy is SignedUpdateStore.Loaded.Ignored && legacy.reason.contains("malformed"), legacy.toString())
        assertFalse(file().exists())

        // 半截 JSON
        writeRaw(envelope(k).dropLast(40))
        val truncated = store().load(fresh())
        assertTrue(truncated is SignedUpdateStore.Loaded.Ignored && truncated.reason.contains("malformed"), truncated.toString())
        assertFalse(file().exists())

        // 超过整文件读盘上限（root 植入的超大文件）：不读入内存，直接清盘
        writeRaw("x".repeat(2_048))
        val oversized = SignedUpdateStore(file(), maxFileBytes = 1_024).load(fresh())
        assertTrue(oversized is SignedUpdateStore.Loaded.Ignored && oversized.reason.contains("exceed"), oversized.toString())
        assertFalse(file().exists())

        // 空文件 = 无持久化信封
        writeRaw("")
        assertEquals(SignedUpdateStore.Loaded.Absent, store().load(fresh()))

        // 非法 / 超限正文不落盘
        file().delete()
        store().save("y".repeat(OnlineChannel.MAX_ENVELOPE_BYTES + 1))
        assertFalse(file().exists())
        store().save("{not an envelope")
        assertFalse(file().exists())
    }
}
