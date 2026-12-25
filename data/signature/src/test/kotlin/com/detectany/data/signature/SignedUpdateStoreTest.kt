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
 * Exercise persistence across restarts. Storing only the last delta loses its prerequisites.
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

    /** Use the desktop JDK to sign independently of the Android verifier. */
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

    /** Replace the complete database with the requested version. */
    private fun envelope(k: Key, version: Long = base + 1): String =
        signed(k, SignedUpdate(version, null, BundledSignatureDb.db.copy(version = version), ""))

    /** Add one path entry. */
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

    /** Write an unvalidated fixture directly to disk. */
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

        // Import and persist the first update.
        val text = envelope(k)
        assertTrue(first.apply(decode(text)) is ApplyResult.Applied)
        persisted.save(text)

        // Start with fresh objects and recover only from the file and bundled baseline.
        val second = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = persisted.load(second)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 1, loaded.toString())
        assertEquals(base + 1, second.current().version)
        assertFalse(File(dir, "signature/update.json.tmp").exists(), "Atomic writes should leave no temporary files")
    }

    @Test fun alternateLayoutsReplayOnlyCompleteDependencies() {
        val k = key()
        val disk = store()
        val primary = requireNotNull(BundledSignatureDb.db.mountPair)
        val alternate = primary.copy(parentPoint = "/sbin", childPoint = "/sbin/pts")
        fun envelope(n: Int, items: List<SignatureDb.MountPair>? = null, full: Boolean = false): String {
            val db = SignatureDb(base + n, mountPairAlternates = SignatureDb.AlternateLayouts(items))
            return signed(k, SignedUpdate(db.version, if (full) null else db.version - 1, db, ""))
        }
        fun restart(n: Int, count: Int) {
            val fresh = SignatureStore(verifier = SignatureVerifier(k.pubB64))
            disk.load(fresh)
            assertEquals(base + n, fresh.current().version)
            assertEquals(count, LocalAppLists.EMPTY.collectorEntries(fresh.current()).mountPairAlternates.size)
        }
        disk.save(envelope(1, listOf(alternate)))
        restart(1, 1)
        disk.save(envelope(2))
        restart(2, 1)
        store(maxFileBytes = file().length().toInt()).save(envelope(3, emptyList()))
        restart(2, 1)
        // A process stopped before rename can leave a partial temporary file.
        File(file().parentFile, file().name + ".tmp").writeText("[")
        restart(2, 1)
        disk.save(envelope(3, listOf(primary)))
        disk.save(envelope(4))
        restart(2, 1)
        disk.save(envelope(3, emptyList()))
        restart(3, 0)
        disk.save(envelope(4, listOf(alternate)))
        restart(4, 1)
        disk.save(envelope(6, full = true))
        restart(6, 0)
    }

    @Test fun suSnapshotsReplayReplaceAndClearAtomically() {
        val k = key()
        fun fresh() = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val db = fresh()
        val original = db.current()
        val old = original.paths.first { it.id.startsWith("path.su.") }
        val changed = old.copy(path = "/fixture/replacement/su")
        val added = old.copy(id = "path.su.new", path = "/fixture/added/su")
        val paths = listOf(changed, added)
        val data = SignatureDb(base + 1, paths = paths)
        val update = signed(k, SignedUpdate(base + 1, base, data, ""))
        val gate = java.util.concurrent.CountDownLatch(1)
        val attempts = List(2) {
            java.util.concurrent.FutureTask { gate.await(); db.apply(decode(update)) }.also { Thread(it).start() }
        }
        gate.countDown()
        assertEquals(1, attempts.count { it.get(10, java.util.concurrent.TimeUnit.SECONDS) is ApplyResult.Applied })
        assertTrue(old in original.paths && added !in original.paths)
        val next = envelopeForEmptyDelta(k, base + 2)
        assertTrue(db.apply(decode(next)) is ApplyResult.Applied)
        assertTrue(db.current().paths.containsAll(paths) && old !in db.current().paths)
        val persisted = store()
        persisted.save(update)
        persisted.save(next)
        val after = fresh()
        persisted.load(after)
        assertEquals(db.current(), after.current())
        val reset = SignedUpdate(base + 3, null, original.copy(
            version = base + 3, paths = original.paths.filterNot { it.id.startsWith("path.su.") },
        ), "")
        val text = signed(k, reset)
        assertTrue(after.apply(decode(text)) is ApplyResult.Applied)
        persisted.save(text)
        val restarted = fresh()
        persisted.load(restarted)
        assertEquals(reset.payload, restarted.current())
    }

    private fun envelopeForEmptyDelta(k: Key, version: Long) =
        signed(k, SignedUpdate(version, version - 1, SignatureDb(version), ""))

    @Test
    fun chainedDeltasSurviveRestart() {
        // The final delta alone cannot reconstruct prior changes.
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
        assertTrue(hasPath(second.current(), "path.chain_one"), "Preserve earlier deltas in the chain")
        assertTrue(hasPath(second.current(), "path.chain_two"))
    }

    @Test
    fun appUpgradeThatBundlesAnAppliedDeltaSkipsItAndKeepsTheRest() {
        // Replay an older chain after the app bundles v+1.
        val k = key()
        val d1 = delta(k, base + 1, base, "chain_one")
        store().save(d1)
        store().save(delta(k, base + 2, base + 1, "chain_two"))
        val upgradedBundled = SignatureStore().let { it.merge(BundledSignatureDb.db, decode(d1).payload, base + 1) }

        val fresh = SignatureStore(initial = upgradedBundled, verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Applied && loaded.version == base + 2, loaded.toString())
        assertTrue(hasPath(fresh.current(), "path.chain_two"))
        assertEquals(listOf(base + 2L), persistedChain().map { it.version }, "Drop v+1 once the bundled baseline includes it")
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
        assertFalse(file().exists(), "Clear the chain when the baseline covers all updates")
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
        assertFalse(hasPath(fresh.current(), "path.chain_three"), "Discard deltas based on an invalid envelope")
        assertEquals(listOf(base + 1L), persistedChain().map { it.version }, "Persist only the valid prefix")
    }

    @Test
    fun tamperedFileIsRejectedAndCleared() {
        val k = key()
        store().save(envelope(k))
        val f = file()
        val original = f.readText()
        val marker = original.indexOf("magisk")
        assertTrue(marker >= 0, "Expected editable entry text in the envelope")
        f.writeText(original.replaceRange(marker, marker + "magisk".length, "magisk-tampered"))

        val fresh = SignatureStore(verifier = SignatureVerifier(k.pubB64))
        val loaded = store().load(fresh)
        assertTrue(loaded is SignedUpdateStore.Loaded.Ignored && loaded.reason.contains("signature"), loaded.toString())
        assertEquals(base, fresh.current().version, "Fall back to the bundled baseline")
        assertFalse(f.exists(), "Remove invalid envelopes to avoid rechecking them on every launch")
    }

    @Test
    fun inflatedOuterVersionInFileIsRejectedAndCleared() {
        // The signed payload must prevent a modified outer version from pinning the store.
        val k = key()
        store().save(envelope(k))
        val f = file()
        val original = f.readText()
        val bumped = original.replaceFirst("\"version\":${base + 1}", "\"version\":${1L shl 40}")
        assertTrue(bumped != original, "Expected the envelope version field")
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
        // An unavailable key cannot establish that existing data is invalid. Preserve the file.
        val k = key()
        store().save(envelope(k))
        val original = file().readText()

        val unconfigured = SignatureStore(verifier = null)
        val a = store().load(unconfigured)
        assertTrue(a is SignedUpdateStore.Loaded.Ignored && a.reason.contains("not configured"), a.toString())
        assertEquals(original, file().readText(), "An unconfigured channel must leave files intact")
        assertEquals(base, unconfigured.current().version, "Skip loading updates")

        // Distinguish invalid configuration from a missing key.
        val reason = "update channel unavailable: DA_SIGNATURE_PUBKEY_B64 is not a valid Ed25519 public key"
        val unusable = SignatureStore(verifier = null, channelUnavailableReason = reason)
        val b = store().load(unusable)
        assertTrue(b is SignedUpdateStore.Loaded.Ignored && b.reason == reason, b.toString())
        assertEquals(original, file().readText())
        assertEquals(base, unusable.current().version)
    }

    @Test
    fun onlyEnvelopesSinceTheLastFullOneStayPersisted() {
        // A full replacement makes all preceding deltas redundant.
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

        // Legacy single-object format.
        writeRaw(envelope(k))
        val legacy = store().load(fresh())
        assertTrue(legacy is SignedUpdateStore.Loaded.Ignored && legacy.reason.contains("malformed"), legacy.toString())
        assertFalse(file().exists())

        // Truncated JSON.
        writeRaw(envelope(k).dropLast(40))
        val truncated = store().load(fresh())
        assertTrue(truncated is SignedUpdateStore.Loaded.Ignored && truncated.reason.contains("malformed"), truncated.toString())
        assertFalse(file().exists())

        // Reject an oversized chain before reading its contents.
        writeRaw("x".repeat(2_048))
        val oversized = SignedUpdateStore(file(), maxFileBytes = 1_024).load(fresh())
        assertTrue(oversized is SignedUpdateStore.Loaded.Ignored && oversized.reason.contains("exceed"), oversized.toString())
        assertFalse(file().exists())

        // An empty file represents no saved updates.
        writeRaw("")
        assertEquals(SignedUpdateStore.Loaded.Absent, store().load(fresh()))

        // Reject invalid or oversized bodies before writing.
        file().delete()
        store().save("y".repeat(OnlineChannel.MAX_ENVELOPE_BYTES + 1))
        assertFalse(file().exists())
        store().save("{not an envelope")
        assertFalse(file().exists())
    }
}
