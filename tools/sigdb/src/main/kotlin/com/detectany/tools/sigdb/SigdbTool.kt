package com.detectany.tools.sigdb

import com.detectany.data.signature.ApplyResult
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.OnlineChannel
import com.detectany.data.signature.SignatureDb
import com.detectany.data.signature.SignatureStore
import com.detectany.data.signature.SignatureVerifier
import com.detectany.data.signature.SignedUpdate
import com.detectany.data.signature.UpdateCodec
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.io.IOException
import java.io.PrintStream
import java.net.URI
import java.security.SecureRandom
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

internal fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

/** RFC 8410：Ed25519 公钥的 SubjectPublicKeyInfo = 固定前缀 + 32 字节原始公钥（与 SignatureVerifier 的约定一致）。 */
internal val SPKI_PREFIX: ByteArray = hex("302a300506032b6570032100")

/** RFC 5958：Ed25519 私钥的 PKCS#8 封装 = 固定前缀 + 32 字节种子。 */
internal val PKCS8_PREFIX: ByteArray = hex("302e020100300506032b657004220420")

private const val KEY_BYTES = 32

internal class SigdbException(message: String) : RuntimeException(message)

/** ed25519 签名密钥（32 字节种子）；签名走 BouncyCastle 轻量 API，与设备侧验签实现同源。 */
internal class SigningKey(val seed: ByteArray) {
    init {
        require(seed.size == KEY_BYTES) { "ed25519 seed must be $KEY_BYTES bytes, got ${seed.size}" }
    }

    fun sign(message: ByteArray): ByteArray = Ed25519Signer().apply {
        init(true, Ed25519PrivateKeyParameters(seed, 0))
        update(message, 0, message.size)
    }.generateSignature()

    /** X.509 SubjectPublicKeyInfo 的 DER——DA_SIGNATURE_PUBKEY_B64 就是它的 base64。 */
    val spki: ByteArray get() = SPKI_PREFIX + Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
}

internal class Options(private val values: Map<String, String>, private val flags: Set<String>) {
    fun value(name: String): String = values[name]?.takeIf { it.isNotBlank() } ?: throw IllegalArgumentException("--$name is required")
    fun valueOrNull(name: String): String? = values[name]?.takeIf { it.isNotBlank() }
    fun has(name: String): Boolean = valueOrNull(name) != null
    fun flag(name: String): Boolean = name in flags
}

/**
 * 特征库热更新工具：签名信封、生成索引、整链回放。桌面 JVM 用，不进 APK。
 *
 * 信封的编码、验签、合并、索引规划全部复用应用侧实现（[UpdateCodec] / [SignatureStore] / [OnlineChannel]）——
 * 签名覆盖的是应用自己的序列化器重新编码后的规范字节，另写一份迟早字节不一致。每份信封签完都会用
 * 设备上同一段 apply 代码回放一遍，装不上就不落盘。
 */
@OptIn(ExperimentalEncodingApi::class)
object SigdbTool {

    const val EXIT_OK = 0
    const val EXIT_FAILURE = 1
    const val EXIT_USAGE = 2

    private val ENVELOPE_NAME = Regex("sigdb-v(\\d+)\\.json")
    private val REPO_NAME = Regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    private val VALUE_OPTIONS = setOf("out", "payload", "key", "db-dir", "tag", "repo", "pubkey")
    private val FLAG_OPTIONS = setOf("full")
    private val pretty = Json { prettyPrint = true; prettyPrintIndent = "  " }

    fun run(args: List<String>, out: PrintStream = System.out, err: PrintStream = System.err): Int {
        val command = args.firstOrNull() ?: run { usage(err); return EXIT_USAGE }
        if (command in setOf("-h", "--help", "help")) {
            usage(out)
            return EXIT_OK
        }
        val options = try {
            parseOptions(args.drop(1))
        } catch (e: IllegalArgumentException) {
            err.println("usage error: ${e.message}")
            return EXIT_USAGE
        }
        try {
            checkRequired(command, options)
        } catch (e: IllegalArgumentException) {
            err.println("usage error: ${e.message}")
            return EXIT_USAGE
        }
        return try {
            when (command) {
                "gen-key" -> genKey(File(options.value("out")), out)
                "pubkey" -> out.println(Base64.Default.encode(readKey(File(options.value("key"))).spki))
                "export" -> export(options.valueOrNull("out")?.let(::File), out)
                "sign" -> sign(options, out)
                "index" -> index(options, out)
                "verify" -> verify(options, out)
                else -> {
                    err.println("usage error: unknown command '$command'")
                    usage(err)
                    return EXIT_USAGE
                }
            }
            EXIT_OK
        } catch (e: SigdbException) {
            err.println("error: ${e.message}")
            EXIT_FAILURE
        } catch (e: IllegalArgumentException) {
            err.println("error: ${e.message}")
            EXIT_FAILURE
        } catch (e: IOException) {
            err.println("error: ${e.message}")
            EXIT_FAILURE
        }
    }

    /** 各命令的必填项；缺了按用法错误（退出码 2）处理，而不是执行到一半才失败。 */
    private val REQUIRED = mapOf(
        "gen-key" to listOf("out"),
        "pubkey" to listOf("key"),
        "export" to emptyList(),
        "sign" to listOf("payload", "key"),
        "index" to listOf("tag"),
    )

    private fun checkRequired(command: String, o: Options) {
        REQUIRED[command]?.forEach { if (!o.has(it)) throw IllegalArgumentException("--$it is required") }
        if (command == "verify" && !o.has("key") && !o.has("pubkey")) throw IllegalArgumentException("pass --key <pem> or --pubkey <b64>")
    }

    private fun parseOptions(args: List<String>): Options {
        val values = mutableMapOf<String, String>()
        val flags = mutableSetOf<String>()
        var i = 0
        while (i < args.size) {
            val token = args[i]
            val name = token.removePrefix("--").takeIf { token.startsWith("--") } ?: throw IllegalArgumentException("unexpected argument '$token'")
            when {
                name in VALUE_OPTIONS -> {
                    i++
                    if (i >= args.size) throw IllegalArgumentException("--$name needs a value")
                    values[name] = args[i]
                }
                name in FLAG_OPTIONS -> flags += name
                else -> throw IllegalArgumentException("unknown option '$token'")
            }
            i++
        }
        return Options(values, flags)
    }

    // ---- gen-key / pubkey ----

    private fun genKey(file: File, out: PrintStream) {
        if (file.exists()) throw SigdbException("refusing to overwrite existing key file ${file.path}")
        val key = SigningKey(Ed25519PrivateKeyParameters(SecureRandom()).encoded)
        file.parentFile?.mkdirs()
        file.writeText(pem(PKCS8_PREFIX + key.seed))
        // 仅属主可读写（POSIX；Windows 上为空操作）
        file.setReadable(false, false)
        file.setReadable(true, true)
        file.setWritable(false, false)
        file.setWritable(true, true)
        out.println("private key written to ${file.path} (PKCS#8 PEM — keep it offline, never commit it)")
        out.println("public key for DA_SIGNATURE_PUBKEY_B64:")
        out.println(Base64.Default.encode(key.spki))
    }

    internal fun readKey(file: File): SigningKey {
        val body = file.readText().lines().filterNot { it.startsWith("-----") }.joinToString("").trim()
        val der = try {
            Base64.Default.decode(body)
        } catch (e: IllegalArgumentException) {
            throw SigdbException("${file.path}: not a PKCS#8 PEM or base64 DER key")
        }
        if (der.size != PKCS8_PREFIX.size + KEY_BYTES || !der.copyOfRange(0, PKCS8_PREFIX.size).contentEquals(PKCS8_PREFIX)) {
            throw SigdbException("${file.path}: not an Ed25519 PKCS#8 private key (${der.size} bytes)")
        }
        return SigningKey(der.copyOfRange(PKCS8_PREFIX.size, der.size))
    }

    private fun pem(der: ByteArray): String {
        val b64 = Base64.Default.encode(der).chunked(64).joinToString("\n")
        return "-----BEGIN PRIVATE KEY-----\n$b64\n-----END PRIVATE KEY-----\n"
    }

    // ---- export ----

    /** 内置库的规范 JSON（美化输出）；改完作为 --payload 交给 sign --full。排版不影响签名——签的是重新编码后的字节。 */
    private fun export(file: File?, out: PrintStream) {
        val text = pretty.encodeToString(JsonElement.serializer(), UpdateCodec.json.parseToJsonElement(canonicalBundled())) + "\n"
        if (file != null) {
            file.parentFile?.mkdirs()
            file.writeText(text)
            out.println("bundled db v${BundledSignatureDb.db.version} exported to ${file.path}")
        } else {
            out.print(text)
        }
    }

    private fun canonicalBundled(): String = UpdateCodec.payloadBytes(BundledSignatureDb.db).toString(Charsets.UTF_8)

    // ---- sign ----

    private fun sign(o: Options, out: PrintStream) {
        val payload = decodePayload(File(o.value("payload")).readText())
        // 条目字段的合法性沿用设备侧映射：未知的 confidence / category 在这里就抛，而不是发出去才发现装不上
        BundledSignatureDb.toEntries(payload)
        BundledSignatureDb.toSupercallSpecs(payload, strict = true)
        val key = readKey(File(o.value("key")))
        val full = o.flag("full")
        val dbDir = File(o.valueOrNull("db-dir") ?: "db")

        val store = SignatureStore(verifier = SignatureVerifier(Base64.Default.encode(key.spki)))
        val existing = loadChain(dbDir)
        for (envelope in existing) applyOrThrow(store, envelope, "existing chain")
        if (existing.any { it.version >= payload.version }) {
            throw SigdbException("${dbDir.path} already has v${existing.maxOf { it.version }}; delete that envelope before re-signing v${payload.version}")
        }
        val current = store.current().version
        if (payload.version <= current) {
            throw SigdbException("payload version ${payload.version} must be greater than the current db version $current")
        }

        val bytes = UpdateCodec.payloadBytes(payload)
        if (bytes.size > OnlineChannel.MAX_ENVELOPE_BYTES) {
            throw SigdbException("payload is ${bytes.size}B, over the ${OnlineChannel.MAX_ENVELOPE_BYTES}B cap")
        }
        val envelope = SignedUpdate(
            version = payload.version,
            baseVersion = if (full) null else current,
            payload = payload,
            signatureBase64 = Base64.Default.encode(key.sign(bytes)),
        )
        applyOrThrow(store, envelope, "self-check")
        val text = UpdateCodec.json.encodeToString(SignedUpdate.serializer(), envelope) + "\n"
        if (text.toByteArray(Charsets.UTF_8).size > OnlineChannel.MAX_ENVELOPE_BYTES) {
            throw SigdbException("envelope is over the ${OnlineChannel.MAX_ENVELOPE_BYTES}B fetch cap")
        }
        val outFile = File(o.valueOrNull("out") ?: File(dbDir, envelopeName(payload.version)).path)
        outFile.parentFile?.mkdirs()
        outFile.writeText(text)
        out.println("signed v${payload.version} (${if (full) "full" else "delta on v$current"}) -> ${outFile.path} (${bytes.size}B payload)")
    }

    private fun decodePayload(text: String): SignatureDb = try {
        UpdateCodec.json.decodeFromString(SignatureDb.serializer(), text)
    } catch (e: Exception) {
        throw SigdbException("payload is not a SignatureDb JSON (${e.javaClass.simpleName}: ${e.message?.take(160)})")
    }

    /** 用设备上同一段 apply 装载；装不上（签名、基线、大小……）立即报错，不落盘。 */
    private fun applyOrThrow(store: SignatureStore, envelope: SignedUpdate, what: String): Unit {
        when (val result = store.apply(envelope)) {
            is ApplyResult.Applied -> Unit
            is ApplyResult.Rejected -> throw SigdbException("$what: v${envelope.version} rejected — ${result.reason}")
        }
    }

    // ---- verify ----

    private fun verify(o: Options, out: PrintStream) {
        val publicKey = o.valueOrNull("pubkey") ?: Base64.Default.encode(readKey(File(o.value("key"))).spki)
        val store = SignatureStore(verifier = SignatureVerifier(publicKey.trim()))
        val chain = loadChain(File(o.valueOrNull("db-dir") ?: "db"))
        if (chain.isEmpty()) throw SigdbException("no envelopes found")
        var failures = 0
        for (envelope in chain) {
            when (val result = store.apply(envelope)) {
                is ApplyResult.Applied -> out.println("v${envelope.version} applied (now v${store.current().version})")
                is ApplyResult.Rejected -> {
                    failures++
                    out.println("v${envelope.version} REJECTED — ${result.reason}")
                }
            }
        }
        if (failures > 0) throw SigdbException("$failures of ${chain.size} envelopes rejected")
        out.println("chain ok: v${chain.first().version}..v${chain.last().version}, ${chain.size} envelopes")
    }

    // ---- index ----

    /** 目录里已签的信封（按版本升序）；文件名与信封内的 version 必须一致。 */
    internal fun loadChain(dir: File): List<SignedUpdate> {
        val files = dir.listFiles { f -> f.isFile && ENVELOPE_NAME.matches(f.name) }?.toList().orEmpty()
        return files.sortedBy { versionOf(it.name) }.map { file ->
            val envelope = try {
                UpdateCodec.json.decodeFromString(SignedUpdate.serializer(), file.readText())
            } catch (e: Exception) {
                throw SigdbException("${file.path}: not a valid envelope (${e.javaClass.simpleName})")
            }
            if (envelope.version != versionOf(file.name)) {
                throw SigdbException("${file.path}: envelope version ${envelope.version} does not match its file name")
            }
            envelope
        }
    }

    internal fun envelopeName(version: Long): String = "sigdb-v$version.json"

    private fun versionOf(name: String): Long = ENVELOPE_NAME.matchEntire(name)!!.groupValues[1].toLong()

    /**
     * 可发布的索引：每个信封一个带 tag 的不可变地址。地址与索引同在 github.com（设备侧只保留同源条目）。
     * 生成后用设备侧的 parseDocument + planFrom 自检一遍。
     */
    internal fun buildIndex(chain: List<SignedUpdate>, repo: String, tag: String): String {
        if (!REPO_NAME.matches(repo)) throw SigdbException("--repo must look like owner/repo, got '$repo'")
        if (tag.isBlank() || tag.any { it == '/' || it.isWhitespace() }) throw SigdbException("--tag must be a release tag, got '$tag'")
        if (chain.isEmpty()) throw SigdbException("no envelopes to index")
        val entries = chain.sortedBy { it.version }.map {
            OnlineChannel.IndexEntry(it.version, "https://github.com/$repo/releases/download/$tag/${envelopeName(it.version)}")
        }
        val text = pretty.encodeToString(ListSerializer(OnlineChannel.IndexEntry.serializer()), entries) + "\n"
        val indexUrl = URI("https://github.com/$repo/releases/latest/download/index.json")
        val document = OnlineChannel.parseDocument(text) as? OnlineChannel.Document.Index
            ?: throw SigdbException("generated index does not parse as an index")
        val planned = OnlineChannel.planFrom(document, 0L, indexUrl)
        if (planned.size != entries.size) throw SigdbException("only ${planned.size} of ${entries.size} index entries survive same-origin planning")
        if (text.toByteArray(Charsets.UTF_8).size > OnlineChannel.MAX_INDEX_BYTES) {
            throw SigdbException("index is over the ${OnlineChannel.MAX_INDEX_BYTES}B cap")
        }
        return text
    }

    private fun index(o: Options, out: PrintStream) {
        val repo = o.valueOrNull("repo") ?: gitRepo() ?: throw SigdbException("pass --repo owner/repo (could not read the origin remote)")
        val text = buildIndex(loadChain(File(o.valueOrNull("db-dir") ?: "db")), repo, o.value("tag"))
        val file = o.valueOrNull("out")?.let(::File)
        if (file != null) {
            file.parentFile?.mkdirs()
            file.writeText(text)
            out.println("index for $repo@${o.value("tag")} written to ${file.path}")
        } else {
            out.print(text)
        }
    }

    private fun gitRepo(): String? = runCatching {
        val url = ProcessBuilder("git", "remote", "get-url", "origin").redirectErrorStream(true).start().inputStream.bufferedReader().readText().trim()
        Regex("github\\.com[:/]([^/]+)/([^/]+?)(?:\\.git)?/?$").matchEntire(url)?.let { "${it.groupValues[1]}/${it.groupValues[2]}" }
    }.getOrNull()

    private fun usage(out: PrintStream) {
        out.println(
            """
            usage: sigdb <command> [options]
              gen-key --out <pem>                         generate an ed25519 key pair; prints DA_SIGNATURE_PUBKEY_B64
              pubkey --key <pem>                          print the public key of an existing key file
              export [--out <json>]                       dump the bundled db (starting point for a full envelope)
              sign --payload <json> --key <pem> [--full] [--db-dir db] [--out <json>]
                                                          sign an envelope; delta base = last envelope in db-dir (or bundled)
              verify (--key <pem> | --pubkey <b64>) [--db-dir db]
                                                          replay the chain through the same apply code as on device
              index --tag <tag> [--repo owner/repo] [--db-dir db] [--out <json>]
                                                          build the publishable index.json for a release tag
            exit codes: 0 ok · 1 failure · 2 usage
            """.trimIndent(),
        )
    }
}
