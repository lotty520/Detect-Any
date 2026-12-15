package com.detectany.data.signature

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.math.ec.rfc8032.Ed25519
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/** 签名更新信封（任务 4.2）。签名覆盖 payload 的规范 JSON 字节。 */
@Serializable
data class SignedUpdate(
    val version: Long,
    /** 增量模式的基线版本；null = 全量 */
    val baseVersion: Long? = null,
    val payload: SignatureDb,
    /** ed25519 对 payloadBytes 的签名（base64） */
    val signatureBase64: String,
)

object UpdateCodec {
    val json: Json get() = BundledSignatureDb.json

    /** payload 的规范字节（签名与验证的共同输入）。 */
    fun payloadBytes(payload: SignatureDb): ByteArray =
        BundledSignatureDb.json.encodeToString(SignatureDb.serializer(), payload).toByteArray(Charsets.UTF_8)
}

/**
 * ed25519 验签器（内置公钥；测试与运营期可注入密钥对）。
 *
 * 2026-12-15 审计返修：原实现走 JCA（KeyFactory / Signature.getInstance("Ed25519")）——Android 平台的
 * Conscrypt 没有注册 Ed25519，构造即抛 NoSuchAlgorithmException，更新通道在设备上从未可用过；
 * 主机测试全绿只因桌面 JDK 自带 SunEC。现改用 BouncyCastle 轻量 API（直接调用，不经 JCA
 * provider 查找；bcprov 本就是本模块依赖），Base64 改用 Kotlin 标准库（JDK 自带的 Base64 工具类需 API 26）。
 * 设备侧实证见 app 的 SignatureVerifierDeviceTest。
 */
@OptIn(ExperimentalEncodingApi::class)
class SignatureVerifier(publicKeyX509Base64: String) {

    /** 原始 32 字节公钥（从 X.509 SubjectPublicKeyInfo 中取出）。 */
    private val publicKey: ByteArray = decodePublicKey(publicKeyX509Base64)

    /** 校验对 [SignedUpdate.payload] 规范字节的签名。 */
    fun verify(update: SignedUpdate): Boolean =
        verify(UpdateCodec.payloadBytes(update.payload), update.signatureBase64)

    /** 校验对任意消息的签名（base64）。坏 base64 / 长度不符一律判为不通过，不抛。 */
    fun verify(message: ByteArray, signatureBase64: String): Boolean = runCatching {
        val signature = Base64.Default.decode(signatureBase64)
        signature.size == SIGNATURE_BYTES && Ed25519.verify(signature, 0, publicKey, 0, message, 0, message.size)
    }.getOrDefault(false)

    companion object {
        private const val KEY_BYTES = 32
        private const val SIGNATURE_BYTES = 64

        /** RFC 8410 §4：Ed25519 公钥 SubjectPublicKeyInfo 的固定前缀（算法标识 1.3.101.112 + 32 字节比特串）。 */
        private val ED25519_SPKI_PREFIX =
            byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

        /** 严格解析 X.509 base64 → 原始公钥；非 Ed25519 SPKI 抛 IllegalArgumentException。 */
        internal fun decodePublicKey(publicKeyX509Base64: String): ByteArray {
            val der = Base64.Default.decode(publicKeyX509Base64)
            require(
                der.size == ED25519_SPKI_PREFIX.size + KEY_BYTES &&
                    der.copyOfRange(0, ED25519_SPKI_PREFIX.size).contentEquals(ED25519_SPKI_PREFIX),
            ) { "not an Ed25519 SubjectPublicKeyInfo (${der.size} bytes)" }
            return der.copyOfRange(ED25519_SPKI_PREFIX.size, der.size)
        }
    }
}

/** 更新应用结果。 */
sealed interface ApplyResult {
    data class Applied(val db: SignatureDb) : ApplyResult

    /**
     * @property kind 拒绝类别。持久化回放（SignedUpdateStore）据此区分「丢弃这一份、链上其余照常」
     *   与「这一份不合规、其后全部作废」，以及「通道不可用、不是信封的问题」。
     */
    data class Rejected(val reason: String, val kept: SignatureDb, val kind: Rejection = Rejection.CONTENT) : ApplyResult
}

enum class Rejection {
    /** 信封本身不合规（大小 / 签名 / 信封版本 / 增量基线）。其后信封建立在它之上，一并作废。 */
    CONTENT,

    /** 版本不高于当前库——app 升版后内置基线已含。丢弃这一份，链上其余照常。 */
    ALREADY_INCLUDED,

    /** 更新通道不可用（未配置公钥 / 公钥不可用）：无法判定，不得据此处置落盘内容。 */
    CHANNEL_UNAVAILABLE,
}

/**
 * 特征库存储（任务 4.2）：验证 → 版本检查 → 增量合并 → 装载即生效。
 * 约束：单次增量 ≤200KB；任何拒绝路径 MUST 保留旧版本。
 */
class SignatureStore(
    initial: SignatureDb = BundledSignatureDb.db,
    /** null = 更新通道不可用（仅内置基线；发布密钥装配后注入），原因见 [channelUnavailableReason] */
    private val verifier: SignatureVerifier? = null,
    private val maxDeltaBytes: Int = 200 * 1024,
    /**
     * [verifier] 为 null 时的拒绝原因；null = 未配置公钥。
     * 公钥配置了但不可用时由装配方传入具体原因——否则 UI 上显示的是「未配置」，排查方向全错。
     */
    private val channelUnavailableReason: String? = null,
) {
    @Volatile
    private var currentDb: SignatureDb = initial

    fun current(): SignatureDb = currentDb

    /**
     * 2026-12-15 审计返修：加锁。版本检查与写入必须原子——在线刷新线程与 UI 导入是两个并发调用方，
     * 无锁时可能丢更新，或让落盘内容比内存旧。
     */
    @Synchronized
    fun apply(update: SignedUpdate): ApplyResult {
        val bytes = UpdateCodec.payloadBytes(update.payload)
        if (bytes.size > maxDeltaBytes) {
            return ApplyResult.Rejected("payload ${bytes.size}B exceeds cap $maxDeltaBytes", currentDb)
        }
        if (verifier == null) {
            return ApplyResult.Rejected(
                channelUnavailableReason ?: "update channel not configured (bundled only)",
                currentDb,
                Rejection.CHANNEL_UNAVAILABLE,
            )
        }
        if (!verifier.verify(update)) {
            return ApplyResult.Rejected("bad ed25519 signature", currentDb)
        }
        // 2026-12-14 审计修复：签名只覆盖 payload，外层 version/baseVersion 不在签名字节内。
        // 不绑定的话，把外层 version 改大即可把 store 钉在高版本——之后一切合法更新都被
        // 下面的「版本回退」检查拒绝，更新通道被永久锁死（信封落盘后跨重启仍生效）。
        // 约定：信封 version MUST 等于 payload.version，使版本号落在签名覆盖范围内。
        if (update.version != update.payload.version) {
            return ApplyResult.Rejected(
                "envelope version ${update.version} not covered by signature (payload.version=${update.payload.version})",
                currentDb,
            )
        }
        if (update.version <= currentDb.version) {
            return ApplyResult.Rejected(
                "version regression: ${update.version} <= ${currentDb.version}",
                currentDb,
                Rejection.ALREADY_INCLUDED,
            )
        }
        val merged: SignatureDb = if (update.baseVersion == null) {
            update.payload.copy(version = update.version)
        } else {
            if (update.baseVersion != currentDb.version) {
                return ApplyResult.Rejected("delta base mismatch: expected ${currentDb.version}, got ${update.baseVersion}", currentDb)
            }
            merge(currentDb, update.payload, update.version)
        }
        currentDb = merged
        return ApplyResult.Applied(merged)
    }

    /** 增量合并：按 id 去重替换、追加新条目；黑名单/基线按 key 去重合并。 */
    internal fun merge(base: SignatureDb, delta: SignatureDb, newVersion: Long): SignatureDb = SignatureDb(
        version = newVersion,
        paths = mergeById(base.paths, delta.paths) { it.id },
        apps = mergeById(base.apps, delta.apps) { it.id },
        sockets = mergeById(base.sockets, delta.sockets) { it.id },
        properties = mergeById(base.properties, delta.properties) { it.id },
        // 2026-11-10 审计修复：v7 新增 filesystems 段时遗漏此处——增量合并
        // 会静默丢弃内置 fs.susfs 条目（data class 默认空列表），热更新通道
        // 一启用即触发 susfs fstype 检测失效
        filesystems = mergeById(base.filesystems, delta.filesystems) { it.id },
        supercalls = base.supercalls + delta.supercalls.filter { d -> base.supercalls.none { it.family == d.family } },
        keyboxBlacklist = base.keyboxBlacklist + delta.keyboxBlacklist.filterNot { d -> base.keyboxBlacklist.any { it.serialHex == d.serialHex } },
        deviceBaselines = base.deviceBaselines + delta.deviceBaselines.filterNot { d -> base.deviceBaselines.any { it.model == d.model } },
    )

    private fun <T> mergeById(base: List<T>, delta: List<T>, id: (T) -> String): List<T> {
        val byId = base.associateBy(id).toMutableMap()
        delta.forEach { byId[id(it)] = it }
        return byId.values.toList()
    }
}
