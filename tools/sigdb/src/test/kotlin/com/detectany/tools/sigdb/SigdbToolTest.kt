package com.detectany.tools.sigdb

import com.detectany.data.signature.ApplyResult
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.OnlineChannel
import com.detectany.data.signature.SignatureStore
import com.detectany.data.signature.SignatureVerifier
import com.detectany.data.signature.SignedUpdate
import com.detectany.data.signature.UpdateCodec
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.net.URI
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Verify interoperability between the desktop signing tool and application loader, including CLI
 * exit codes.
 */
@OptIn(ExperimentalEncodingApi::class)
class SigdbToolTest {

    private val base: Long get() = BundledSignatureDb.db.version
    private val dirs = mutableListOf<File>()

    @AfterTest
    fun cleanup() {
        dirs.forEach { it.deleteRecursively() }
    }

    private fun tempDir(): File =
        File(System.getProperty("java.io.tmpdir"), "sigdb-test-${Random.nextLong().toUInt()}").also {
            dirs += it
            it.mkdirs()
        }

    private class Output {
        val bytes = ByteArrayOutputStream()
        val stream = PrintStream(bytes)
        val text: String get() = bytes.toString("UTF-8")
    }

    /** A hand-written delta contains only new entries. */
    private fun deltaJson(version: Long, id: String = "prop.test") =
        """{"version": $version, "properties": [{"id": "$id", "keyPrefix": "ro.test", "confidence": "C", "category": "ROOT_USERSPACE", "valueContains": "x"}]}"""

    private class Fixture(val key: File, val dbDir: File, val publicKey: String)

    private fun fixture(): Fixture {
        val dir = tempDir()
        val key = File(dir, "k.pem")
        val out = Output()
        assertEquals(SigdbTool.EXIT_OK, SigdbTool.run(listOf("gen-key", "--out", key.path), out.stream), out.text)
        return Fixture(key, File(dir, "db"), out.text.trim().lines().last())
    }

    private fun sign(f: Fixture, payloadText: String, extra: List<String> = listOf()): Pair<Int, String> {
        val payload = File(f.key.parentFile, "payload-${Random.nextInt()}.json").apply { writeText(payloadText) }
        val out = Output()
        val code = SigdbTool.run(listOf("sign", "--payload", payload.path, "--key", f.key.path, "--db-dir", f.dbDir.path) + extra, out.stream, out.stream)
        return code to out.text
    }

    private fun envelope(file: File): SignedUpdate = UpdateCodec.json.decodeFromString(SignedUpdate.serializer(), file.readText())

    @Test fun alternateLayoutsAreVerifiedAgainstTheDesktopChain() {
        val f = fixture()
        val pair = requireNotNull(BundledSignatureDb.db.mountPair)
        val alt = pair.copy(parentPoint = "/sbin", childPoint = "/sbin/pts")
        val encoded = UpdateCodec.json.encodeToString(com.detectany.data.signature.SignatureDb.MountPair.serializer(), alt)
        fun write(n: Int, field: String) = sign(f, """{"version":${base + n},"mountPairAlternates":$field}""").first
        assertTrue(write(1, "null") != SigdbTool.EXIT_OK)
        assertEquals(SigdbTool.EXIT_OK, write(1, "[$encoded]"))
        assertEquals(SigdbTool.EXIT_OK, sign(f, deltaJson(base + 2)).first)
        assertEquals(SigdbTool.EXIT_OK, write(3, "[]"))
        val chain = SigdbTool.loadChain(f.dbDir)
        assertEquals(listOf(alt), chain.first().payload.mountPairAlternates.items)
        assertNull(chain[1].payload.mountPairAlternates.items)
        assertTrue(requireNotNull(chain.last().payload.mountPairAlternates.items).isEmpty())
    }

    @Test fun signingRejectsInvalidSuPolicyBeforeWriting() {
        val f = fixture()
        val payload = """{"version":${base + 1},"paths":[{"id":"path.su.demo","path":"/fixture/su","confidence":"A","category":"ROOT_USERSPACE"}]}"""
        val (code, reason) = sign(f, payload)
        assertTrue(code != SigdbTool.EXIT_OK && "invalid su classification" in reason, reason)
        assertTrue(f.dbDir.listFiles().isNullOrEmpty())
    }

    @Test
    fun genKeyWritesPemAndPrintsAKeyTheVerifierAccepts() {
        val f = fixture()
        val key = SigdbTool.readKey(f.key)
        assertEquals(32, key.seed.size)
        val verifier = SignatureVerifier(f.publicKey) // Validate the Ed25519 public key encoding at construction.
        assertTrue(verifier.verify(ByteArray(0), Base64.Default.encode(key.sign(ByteArray(0)))))
        // Never overwrite an existing key.
        assertEquals(SigdbTool.EXIT_FAILURE, SigdbTool.run(listOf("gen-key", "--out", f.key.path), Output().stream))
        // Derive the same public key from the stored private key.
        val out = Output()
        assertEquals(SigdbTool.EXIT_OK, SigdbTool.run(listOf("pubkey", "--key", f.key.path), out.stream))
        assertEquals(f.publicKey, out.text.trim())
    }

    @Test
    fun signedDeltaReplaysThroughTheStore() {
        val f = fixture()
        val (code, text) = sign(f, deltaJson(base + 1))
        assertEquals(SigdbTool.EXIT_OK, code, text)
        val file = File(f.dbDir, "sigdb-v${base + 1}.json")
        val envelope = envelope(file)
        assertEquals(base, envelope.baseVersion, "Use the bundled version as the delta baseline")
        assertEquals(base + 1, envelope.version)
        assertTrue(text.contains("delta on v$base"))

        val store = SignatureStore(verifier = SignatureVerifier(f.publicKey))
        val result = store.apply(envelope)
        assertTrue(result is ApplyResult.Applied, "$result")
        assertEquals(base + 1, store.current().version)
        assertTrue(store.current().properties.any { it.id == "prop.test" }, "Merge new entries into the current database")
        assertTrue(store.current().paths.containsAll(BundledSignatureDb.db.paths), "Preserve other entries")
    }

    @Test
    fun tamperedPayloadIsRejectedByTheStore() {
        val f = fixture()
        assertEquals(SigdbTool.EXIT_OK, sign(f, deltaJson(base + 1)).first)
        val original = envelope(File(f.dbDir, "sigdb-v${base + 1}.json"))
        val tampered = original.copy(payload = original.payload.copy(properties = original.payload.properties.map { it.copy(valueContains = "y") }))
        val store = SignatureStore(verifier = SignatureVerifier(f.publicKey))
        val result = store.apply(tampered)
        assertTrue(result is ApplyResult.Rejected && result.reason.contains("signature"), "$result")
        assertEquals(base, store.current().version, "Keep the previous version on rejection")
    }

    @Test
    fun fullEnvelopeReplacesTheDatabase() {
        val f = fixture()
        val full = """{"version": ${base + 1}, "paths": [{"id": "only.one", "path": "/x", "confidence": "C", "category": "ROOT_USERSPACE"}]}"""
        val (code, text) = sign(f, full, listOf("--full"))
        assertEquals(SigdbTool.EXIT_OK, code, text)
        val envelope = envelope(File(f.dbDir, "sigdb-v${base + 1}.json"))
        assertNull(envelope.baseVersion)
        val store = SignatureStore(verifier = SignatureVerifier(f.publicKey))
        assertTrue(store.apply(envelope) is ApplyResult.Applied)
        assertEquals(listOf("only.one"), store.current().paths.map { it.id }, "A full envelope replaces all previous entries")
    }

    @Test
    fun chainSignsInOrderAndIndexStaysSameOrigin() {
        val f = fixture()
        assertEquals(SigdbTool.EXIT_OK, sign(f, deltaJson(base + 1, "prop.first")).first)
        // Use the last version as the next delta baseline.
        assertEquals(SigdbTool.EXIT_OK, sign(f, deltaJson(base + 2, "prop.second")).first)
        assertEquals(base + 1, envelope(File(f.dbDir, "sigdb-v${base + 2}.json")).baseVersion)

        val store = SignatureStore(verifier = SignatureVerifier(f.publicKey))
        SigdbTool.loadChain(f.dbDir).forEach { assertTrue(store.apply(it) is ApplyResult.Applied, "v${it.version}") }
        // Keep bundled entries and append new ones in order.
        assertEquals(BundledSignatureDb.db.properties.size + 2, store.current().properties.size)
        assertEquals(listOf("prop.first", "prop.second"), store.current().properties.map { it.id }.takeLast(2))

        val out = Output()
        val index = File(f.key.parentFile, "index.json")
        assertEquals(
            SigdbTool.EXIT_OK,
            SigdbTool.run(listOf("index", "--tag", "v9.9.9", "--repo", "owner/repo", "--db-dir", f.dbDir.path, "--out", index.path), out.stream),
            out.text,
        )
        val document = OnlineChannel.parseDocument(index.readText())
        assertTrue(document is OnlineChannel.Document.Index)
        val entries = (document as OnlineChannel.Document.Index).entries
        assertEquals(
            listOf(
                OnlineChannel.IndexEntry(base + 1, "https://github.com/owner/repo/releases/download/v9.9.9/sigdb-v${base + 1}.json"),
                OnlineChannel.IndexEntry(base + 2, "https://github.com/owner/repo/releases/download/v9.9.9/sigdb-v${base + 2}.json"),
            ),
            entries,
        )
        // Plan both missing updates in sequence.
        val planned = OnlineChannel.planFrom(document, base, URI("https://github.com/owner/repo/releases/latest/download/index.json"))
        assertEquals(2, planned.size)

        // Replay the entire chain.
        val verifyOut = Output()
        assertEquals(SigdbTool.EXIT_OK, SigdbTool.run(listOf("verify", "--key", f.key.path, "--db-dir", f.dbDir.path), verifyOut.stream), verifyOut.text)
        assertTrue(verifyOut.text.contains("chain ok: v${base + 1}..v${base + 2}, 2 envelopes"), verifyOut.text)
    }

    @Test
    fun invalidPayloadsAreRefusedBeforeAnythingIsWritten() {
        val f = fixture()

        val entry = """{"family":"apatch_supercall","framework":"apatch","superkey":"fixture","helloCmdHex":"1","helloMagicHex":"2"}"""
        for (entries in listOf(entry.replace("\"2\"", "\"0\""), entry.replace("\"1\"", "\"xx\""), "$entry,$entry")) {
            val bad = """{"version":${base + 1},"supercalls":[$entries]}"""
            assertEquals(SigdbTool.EXIT_FAILURE, sign(f, bad).first)
        }

        // Reject unknown categories before writing.
        val badCategory = """{"version": ${base + 1}, "paths": [{"id": "x", "path": "/x", "confidence": "C", "category": "NOPE"}]}"""
        assertEquals(SigdbTool.EXIT_FAILURE, sign(f, badCategory).first)

        // Require a newer database version.
        assertEquals(SigdbTool.EXIT_FAILURE, sign(f, deltaJson(base)).first)
        assertEquals(SigdbTool.EXIT_FAILURE, sign(f, deltaJson(base - 1)).first)

        // JSON outside the expected schema.
        assertEquals(SigdbTool.EXIT_FAILURE, sign(f, "{\"hello\": 1}").first)

        // Reject payloads above the 200 KB limit.
        val huge = """{"version": ${base + 1}, "properties": [{"id": "big", "keyPrefix": "${"k".repeat(210_000)}", "confidence": "C", "category": "ROOT_USERSPACE"}]}"""
        assertEquals(SigdbTool.EXIT_FAILURE, sign(f, huge).first)

        assertTrue(f.dbDir.listFiles().orEmpty().isEmpty(), "Invalid payloads must leave no envelope")
    }

    @Test
    fun resigningAnExistingVersionIsRefused() {
        val f = fixture()
        assertEquals(SigdbTool.EXIT_OK, sign(f, deltaJson(base + 1)).first)
        assertEquals(SigdbTool.EXIT_FAILURE, sign(f, deltaJson(base + 1, "other")).first, "Signing the same version again would replace a published envelope")
    }

    @Test
    fun usageErrorsExitWithCodeTwo() {
        assertEquals(SigdbTool.EXIT_USAGE, SigdbTool.run(emptyList(), Output().stream))
        assertEquals(SigdbTool.EXIT_USAGE, SigdbTool.run(listOf("nope"), Output().stream))
        assertEquals(SigdbTool.EXIT_USAGE, SigdbTool.run(listOf("sign", "--key", "k.pem"), Output().stream), "Missing --payload")
        assertEquals(SigdbTool.EXIT_USAGE, SigdbTool.run(listOf("sign", "--payload", "p.json", "--key", "k.pem", "--bogus"), Output().stream))
    }
}
