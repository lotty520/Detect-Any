package com.detectany.data.signature

import kotlinx.serialization.encodeToString
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** 任务 4.1/4.2 验证：schema 装载 + ed25519 验签 + 增量合并 + 拒绝路径。 */
class SignatureStoreTest {
    @Test
    fun legacyOptionTracksEachSnapshotAndRejectsInvalidCommands() {
        val db = BundledSignatureDb.db
        val entry = db.supercalls.single { it.family == "ksu_prctl" }
        fun snapshot(vararg values: String) = db.copy(supercalls =
            (db.supercalls - entry) + values.map { entry.copy(magic1Hex = it) })
        for (magic in listOf("deadbeef", "8abc1234")) {
            val specs = BundledSignatureDb.toSupercallSpecs(snapshot(magic))
            assertEquals(magic.toLong(16), specs.single { it.family == entry.family }.magic1)
        }
        for (invalid in listOf(snapshot("deadbeef", "deadbeef"), snapshot("xyz"), snapshot("1"), snapshot("100000001"))) {
            val specs = BundledSignatureDb.toSupercallSpecs(invalid)
            assertTrue(specs.none { it.family == entry.family })
            assertTrue(specs.any { it.family == "ksu_reboot" })
            kotlin.test.assertFailsWith<IllegalArgumentException> { BundledSignatureDb.toSupercallSpecs(invalid, strict = true) }
        }
    }

    @Test
    fun apatchMappingIsLocalToTheActiveSnapshot() {
        val db = BundledSignatureDb.db
        val original = db.supercalls.single { it.family == "apatch_supercall" }
        val others = db.supercalls - original
        fun mapped(vararg entries: SignatureDb.SupercallEntry) =
            BundledSignatureDb.toSupercallSpecs(db.copy(supercalls = others + entries))
        val active = mapped(original).single { it.family == original.family }
        assertEquals(0x11581000L, active.helloCmd)
        assertEquals(0x11581158L, active.helloMagic)
        assertEquals(42L, mapped(original.copy(helloMagicHex = "2a")).last().helloMagic)
        val remaining = mapped()
        assertTrue(remaining.any { it.family == "ksu_reboot" })
        assertEquals(remaining, mapped(original, original))
        assertEquals(remaining, mapped(original.copy(superkey = " ")))
        for (value in listOf(null, "", "0", "-1", "+1", "zz", "0x10", "8000000000000000", "00000000000000001")) {
            assertEquals(remaining, mapped(original.copy(helloMagicHex = value)))
            assertEquals(remaining, mapped(original.copy(helloCmdHex = value)))
        }
    }


    /** 动态基线（2026-11-11 根治：测试版本常量相对内置库计算，DB 升版零同步成本） */
    private val base: Long get() = BundledSignatureDb.db.version

    private fun keyPair(): Pair<String, java.security.PrivateKey> {
        val kp = KeyPairGenerator.getInstance("Ed25519").genKeyPair()
        val pubB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
        return pubB64 to kp.private
    }

    private fun sign(priv: java.security.PrivateKey, payload: SignatureDb): String {
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(priv)
        sig.update(UpdateCodec.payloadBytes(payload))
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    @Test
    fun bundledBaselineLoadsAndParses() {
        val db = BundledSignatureDb.db
        assertEquals(base, db.version)
        assertTrue(db.paths.size >= 10)
        assertTrue(db.apps.any { it.id == "app.sukisu" && it.dexStrings.isNotEmpty() })
        assertTrue(db.supercalls.any { it.family == "ksu_reboot" && it.magic1Hex == "deadbeef" })
        // v7：模块目录/数据目录残留 + 内核文件系统类型
        assertTrue(db.paths.any { it.id == "path.trickystore.dir" && it.path == "/data/adb/tricky_store" })
        assertTrue(db.paths.any { it.id == "path.shamiko.module_dir" })
        assertTrue(db.paths.any { it.id == "path.zygisk.module_dir" && it.framework == "zygisknext" })
        assertTrue(db.filesystems.any { it.fsName == "susfs" })
        assertTrue(db.apps.any { it.id == "app.lspatch" || it.id == "app.magiskdelta" })
        assertTrue(db.apps.any { it.id == "app.fakecamera" && it.category == "CAMERA_SPOOF" })
        assertTrue(db.apps.any { it.id == "app.deviceidchanger" && it.category == "DEVICE_SPOOF" })
        assertTrue(db.apps.any { it.id == "app.virtualnet" })
        assertTrue(db.paths.any { it.id == "path.magisk.device_socket" && it.since == "v27" })
        assertTrue(db.paths.any { it.path == "/data/adb/magisk" })
        assertTrue(db.supercalls.none { it.family == "legacy_ksu_prctl" })
        // 采集器视图转换
        val entries = BundledSignatureDb.toEntries()
        assertTrue(entries.apps.size == db.apps.size)
        assertTrue(entries.filesystems.size == db.filesystems.size)
        assertTrue(entries.paths.first().confidence == com.detectany.core.model.Confidence.C)
    }

    @Test
    fun jsonRoundTrip() {
        val text = UpdateCodec.json.encodeToString(SignatureDb.serializer(), BundledSignatureDb.db)
        val back = UpdateCodec.json.decodeFromString(SignatureDb.serializer(), text)
        assertEquals(BundledSignatureDb.db, back)
    }

    @Test
    fun goodUpdateAppliesImmediately() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        // 信封约定（2026-12-14）：version == payload.version——版本号在签名覆盖范围内
        val newDb = store.current().copy(version = base + 1)
        val update = SignedUpdate(version = base + 1, payload = newDb, signatureBase64 = sign(priv, newDb))
        val r = store.apply(update)
        assertTrue(r is ApplyResult.Applied)
        assertEquals(base + 1, store.current().version) // 装载即生效
    }

    @Test
    fun inflatedOuterVersionIsRejectedBeforeItCanPinTheStore() {
        // 2026-12-14 审计修复：外层 version 不在签名内——若不绑定，攻击者只需改大它，
        // 之后所有合法更新都被判「版本回退」，更新通道被永久锁死
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val newDb = store.current().copy(version = base + 1)
        val signature = sign(priv, newDb)
        val inflated = SignedUpdate(version = 1L shl 40, payload = newDb, signatureBase64 = signature)
        val r = store.apply(inflated)
        assertTrue(r is ApplyResult.Rejected && r.reason.contains("not covered by signature"), r.toString())
        assertEquals(base, store.current().version, "store 不得被钉在伪造的高版本上")
        // 真信封随后照常可用
        assertTrue(store.apply(SignedUpdate(version = base + 1, payload = newDb, signatureBase64 = signature)) is ApplyResult.Applied)
    }

    @Test
    fun badSignatureRejectedKeepsOld() {
        val (pub, _) = keyPair()
        val (_, otherPriv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val newDb = store.current().copy(version = 5)
        val forged = SignedUpdate(version = base + 1, payload = newDb, signatureBase64 = sign(otherPriv, newDb))
        val r = store.apply(forged)
        assertTrue(r is ApplyResult.Rejected && r.reason.contains("signature"))
        assertEquals(base, store.current().version) // 旧版保留
    }

    @Test
    fun versionRegressionRejected() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val newDb = store.current().copy(version = 1)
        val update = SignedUpdate(version = 1, payload = newDb, signatureBase64 = sign(priv, newDb))
        assertTrue(store.apply(update) is ApplyResult.Rejected)
    }

    @Test
    fun deltaMergePreservesFilesystemsSection() {
        // 2026-11-10 审计回归：增量合并不得丢弃 filesystems 段（v7 引入时遗漏曾致静默丢失）
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val delta = SignatureDb(
            version = base + 1,
            paths = listOf(SignatureDb.PathEntry("path.new_marker2", "/data/adb/x2", null, "C", "ROOT_KERNEL")),
        )
        val update = SignedUpdate(version = base + 1, baseVersion = base, payload = delta, signatureBase64 = sign(priv, delta))
        val r = store.apply(update)
        assertTrue(r is ApplyResult.Applied, r.toString())
        val db = store.current()
        assertTrue(db.filesystems.any { it.fsName == "susfs" }, "filesystems 段在增量合并后必须保留")
    }

    @Test
    fun deltaMergeByIdAndBlacklist() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val delta = SignatureDb(
            version = base + 1,
            paths = listOf(SignatureDb.PathEntry("path.new_marker", "/data/adb/newthing", "sukisu", "C", "ROOT_KERNEL")),
            keyboxBlacklist = listOf(SignatureDb.KeyboxEntry("aabbcc", "leaked")),
        )
        val update = SignedUpdate(version = base + 1, baseVersion = base, payload = delta, signatureBase64 = sign(priv, delta))
        val r = store.apply(update)
        assertTrue(r is ApplyResult.Applied, r.toString())
        val db = store.current()
        assertTrue(db.paths.any { it.id == "path.new_marker" })
        assertTrue(db.paths.any { it.id == "path.su.system" }) // 旧条目保留
        assertTrue(db.keyboxBlacklist.any { it.serialHex == "aabbcc" })
    }

    @Test
    fun deltaBaseMismatchRejected() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val delta = SignatureDb(version = base + 2)
        val update = SignedUpdate(version = base + 2, baseVersion = base + 1, payload = delta, signatureBase64 = sign(priv, delta))
        val r = store.apply(update)
        assertTrue(r is ApplyResult.Rejected && r.reason.contains("base mismatch"))
    }

    @Test
    fun rejectionKindsSeparateContentFromAlreadyIncludedAndChannel() {
        // 持久化回放按 kind 区分处置：CONTENT 截断其后、ALREADY_INCLUDED 跳过、CHANNEL_UNAVAILABLE 不动文件
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val newDb = store.current().copy(version = base + 1)

        val badSignature = SignedUpdate(base + 1, null, newDb, sign(priv, newDb.copy(paths = emptyList())))
        assertEquals(Rejection.CONTENT, (store.apply(badSignature) as ApplyResult.Rejected).kind)

        assertTrue(store.apply(SignedUpdate(base + 1, null, newDb, sign(priv, newDb))) is ApplyResult.Applied)
        val again = store.apply(SignedUpdate(base + 1, null, newDb, sign(priv, newDb)))
        assertEquals(Rejection.ALREADY_INCLUDED, (again as ApplyResult.Rejected).kind)

        val envelope = SignedUpdate(base + 2, null, newDb.copy(version = base + 2), sign(priv, newDb.copy(version = base + 2)))
        val unconfigured = SignatureStore(verifier = null).apply(envelope) as ApplyResult.Rejected
        assertEquals(Rejection.CHANNEL_UNAVAILABLE, unconfigured.kind)
        assertTrue(unconfigured.reason.contains("not configured"), unconfigured.reason)
        val unusable = SignatureStore(verifier = null, channelUnavailableReason = "key unusable").apply(envelope) as ApplyResult.Rejected
        assertEquals(Rejection.CHANNEL_UNAVAILABLE, unusable.kind)
        assertEquals("key unusable", unusable.reason)
    }

    @Test
    fun oversizedPayloadRejected() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub), maxDeltaBytes = 256)
        val big = store.current().let { db ->
            db.copy(paths = (0 until 64).map { SignatureDb.PathEntry("p$it", "/x/$it", null, "C", "ROOT_USERSPACE") })
        }
        val update = SignedUpdate(version = base + 1, payload = big, signatureBase64 = sign(priv, big))
        val r = store.apply(update)
        assertTrue(r is ApplyResult.Rejected && r.reason.contains("exceeds"))
    }
}
