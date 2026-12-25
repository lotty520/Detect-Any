package com.detectany.data.signature

import kotlinx.serialization.encodeToString
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Verify schema conversion, signed updates, delta merges and rejection behavior. */
class SignatureStoreTest {
    @Test fun alternateRequiresCompatibleEffectivePrimaryAndStrictEncoding() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val primary = requireNotNull(store.current().mountPair)
        val alt = primary.copy(parentPoint = "/sbin", childPoint = "/sbin/pts")
        fun payload(vararg pairs: SignatureDb.MountPair) = SignatureDb(store.current().version + 1,
            mountPairAlternates = SignatureDb.AlternateLayouts(pairs.toList()))
        fun apply(db: SignatureDb, full: Boolean = false) = store.apply(
            SignedUpdate(db.version, if (full) null else store.current().version, db, sign(priv, db)),
        )
        for (bad in listOf(primary, alt.copy(source = "other"), alt.copy(framework = "other"),
            alt.copy(parentType = "other"), alt.copy(childType = "other"), alt.copy(parentPoint = "/sbin/.."),
            alt.copy(childPoint = "/sbin/other/pts"), alt.copy(parentPoint = primary.childPoint,
                childPoint = primary.childPoint + "/pts"))) {
            assertTrue(apply(payload(bad)) is ApplyResult.Rejected)
        }
        assertTrue(apply(payload(alt, alt)) is ApplyResult.Rejected)
        assertTrue(apply(payload(alt), full = true) is ApplyResult.Rejected)
        assertEquals(base, store.current().version)
        val add = payload(alt)
        val signed = SignedUpdate(add.version, base, add, sign(priv, add))
        // An old decoder omitting the new field cannot verify the re-encoded payload.
        assertTrue(store.apply(signed.copy(payload = SignatureDb(add.version))) is ApplyResult.Rejected)
        assertTrue(apply(add) is ApplyResult.Applied)
        val frozen = store.current()
        assertTrue(apply(SignatureDb(base + 2, mountPair = alt)) is ApplyResult.Rejected)
        assertTrue(store.current() === frozen)
        val replacement = alt.copy(parentPoint = "/other", childPoint = "/other/pts")
        assertTrue(apply(payload(replacement)) is ApplyResult.Applied)
        assertEquals(listOf(replacement), store.current().mountPairAlternates.items)
        assertEquals(listOf(alt), frozen.mountPairAlternates.items)
        for (bad in listOf("null", "[null]", "true", "{}", "[1]")) {
            kotlin.test.assertFailsWith<kotlinx.serialization.SerializationException> {
                UpdateCodec.json.decodeFromString(SignatureDb.serializer(),
                    """{"version":1,"mountPairAlternates":$bad}""")
            }
        }
        assertTrue(apply(payload(), full = true) is ApplyResult.Applied)
        assertEquals("""{"version":${base + 3},"mountPairAlternates":[]}""",
            UpdateCodec.payloadBytes(store.current()).decodeToString())
    }

    @Test fun mountChecksAreOptionalAndReplacedAtomically() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        fun apply(db: SignatureDb, full: Boolean = false) = store.apply(
            SignedUpdate(db.version, if (full) null else store.current().version, db, sign(priv, db)),
        )
        val checks = requireNotNull(store.current().mountChecks)
        assertTrue(checks.devpts)
        assertEquals("apatch", store.current().overlaySources[checks.overlaySource])
        for (source in listOf("", "a b", "../test", "*", "a".repeat(65))) {
            assertTrue(apply(SignatureDb(base + 1, mountChecks = checks.copy(overlaySource = source))) is ApplyResult.Rejected)
            assertEquals(base, store.current().version)
        }
        assertTrue(apply(SignatureDb(base + 1)) is ApplyResult.Applied)
        assertEquals(checks, store.current().mountChecks)
        val off = SignatureDb.MountChecks()
        assertTrue(apply(SignatureDb(base + 2, mountChecks = off)) is ApplyResult.Applied)
        assertEquals(false, LocalAppLists.EMPTY.collectorEntries(store.current()).mountChecks?.devpts)
        assertEquals(null, store.current().mountChecks?.overlaySource)
        assertTrue(apply(SignatureDb(base + 3), full = true) is ApplyResult.Applied)
        assertEquals(null, BundledSignatureDb.toEntries(store.current()).mountChecks)
    }

    @Test fun overlaySourcesFollowTheActiveSnapshot() {
        val legacy = BundledSignatureDb.json.decodeFromString(SignatureDb.serializer(), """{"version":22}""")
        assertTrue(legacy.overlaySources.isEmpty())
        assertEquals("""{"version":22}""", UpdateCodec.payloadBytes(legacy).decodeToString())
        val db = BundledSignatureDb.db
        assertEquals("apatch", db.overlaySources["APatch"])
        val next = db.version + 1
        val store = SignatureStore()
        assertEquals(db.overlaySources, store.merge(db, SignatureDb(next), next).overlaySources)
        val delta = SignatureDb(next, overlaySources = mapOf("APatch" to "updated", "new" to "other"))
        val merged = store.merge(db, delta, next)
        assertEquals("updated", merged.overlaySources["APatch"])
        assertEquals("other", merged.overlaySources["new"])
        assertEquals("apatch", db.overlaySources["APatch"])
    }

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


    /** Derive fixture versions from the current bundled baseline. */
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

    @Test fun mountPairIsOptionalValidatedAndReplacedAsOneUnit() {
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val pair = requireNotNull(store.current().mountPair)
        assertEquals("APatch", pair.source)
        assertEquals("/debug_ramdisk/pts", pair.childPoint)
        fun apply(db: SignatureDb, full: Boolean = false) = store.apply(
            SignedUpdate(db.version, if (full) null else store.current().version, db, sign(priv, db)),
        )
        for (bad in listOf(
            pair.copy(parentPoint = "/../bad", childPoint = "/../bad/pts"),
            pair.copy(childPoint = "/unrelated/pts"), pair.copy(childPoint = pair.childPoint + "/extra"),
            pair.copy(source = "APatch*"), pair.copy(framework = ""), pair.copy(parentType = " "), pair.copy(childType = ".."),
        )) {
            val payload = SignatureDb(base + 1, mountPair = bad)
            assertTrue(apply(payload) is ApplyResult.Rejected)
            assertEquals(base, store.current().version)
            kotlin.test.assertFailsWith<IllegalStateException> {
                BundledSignatureDb.loadResource(UpdateCodec.payloadBytes(payload).inputStream())
            }
        }
        assertTrue(apply(SignatureDb(base + 1)) is ApplyResult.Applied)
        assertEquals(pair, store.current().mountPair)
        val next = pair.copy(parentPoint = "/fixture", childPoint = "/fixture/term")
        assertTrue(apply(SignatureDb(base + 2, mountPair = next)) is ApplyResult.Applied)
        assertEquals(next.childPoint, LocalAppLists.EMPTY.collectorEntries(store.current()).mountPair?.childPoint)
        assertTrue(apply(SignatureDb(base + 3), full = true) is ApplyResult.Applied)
        assertEquals(null, BundledSignatureDb.toEntries(store.current()).mountPair)
    }

    @Test fun invalidResourcesAndSuUpdatesAreRejectedAtomically() {
        kotlin.test.assertFailsWith<IllegalStateException> { BundledSignatureDb.loadResource(null) }
        kotlin.test.assertFailsWith<IllegalArgumentException> { BundledSignatureDb.loadResource("{".byteInputStream()) }
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val before = store.current()
        val entry = SignatureDb.PathEntry("path.su.fixture", "/fixture/su", null, "C", "ROOT_USERSPACE")
        val invalid = listOf("relative/su", "/bad//su", "/../su", "/./su", "/a*/su", "/a\u0000/su",
            "/data/user/0/test/su", "/data/data/test/su", "/fixture/other").map { listOf(entry.copy(path = it)) } +
            listOf(listOf(entry, entry), listOf(entry, entry.copy(id = "path.su.other")),
                listOf(entry.copy(confidence = "B")), listOf(entry.copy(category = "HOOK")),
                listOf(entry.copy(id = "path.other")), listOf(entry.copy(framework = "test")))
        for (paths in invalid) {
            val data = SignatureDb(base + 1, paths = paths)
            kotlin.test.assertFailsWith<IllegalStateException> {
                BundledSignatureDb.loadResource(UpdateCodec.payloadBytes(data).inputStream())
            }
            assertTrue(store.apply(SignedUpdate(data.version, base, data, sign(priv, data))) is ApplyResult.Rejected)
            assertTrue(before === store.current())
        }
        val collision = entry.copy(path = before.paths.first { it.id.startsWith("path.su.") }.path)
        val delta = SignatureDb(base + 1, paths = listOf(collision))
        assertTrue(store.apply(SignedUpdate(delta.version, base, delta, sign(priv, delta))) is ApplyResult.Rejected)
        assertTrue(before === store.current())
    }

    @Test
    fun bundledBaselineLoadsAndParses() {
        val db = BundledSignatureDb.db
        assertEquals(base, db.version)
        assertTrue(db.paths.size >= 10)
        assertTrue(db.apps.isEmpty())
        assertTrue(db.paths.none { it.path.startsWith("/data/data/") })
        assertTrue(db.supercalls.any { it.family == "ksu_reboot" && it.magic1Hex == "deadbeef" })
        // Module and data directory artifacts.
        assertTrue(db.paths.any { it.id == "path.trickystore.dir" && it.path == "/data/adb/tricky_store" })
        assertTrue(db.paths.any { it.id == "path.shamiko.module_dir" })
        assertTrue(db.paths.any { it.id == "path.zygisk.module_dir" && it.framework == "zygisknext" })
        assertTrue(db.filesystems.any { it.fsName == "susfs" })
        assertTrue(db.paths.any { it.id == "path.magisk.device_socket" && it.since == "v27" })
        assertTrue(db.paths.any { it.path == "/data/adb/magisk" })
        assertTrue(db.supercalls.none { it.family == "legacy_ksu_prctl" })
        // Convert entries to collector views.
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
        // Bind the outer version to the signed payload version.
        val newDb = store.current().copy(version = base + 1)
        val update = SignedUpdate(version = base + 1, payload = newDb, signatureBase64 = sign(priv, newDb))
        val r = store.apply(update)
        assertTrue(r is ApplyResult.Applied)
        assertEquals(base + 1, store.current().version) // Apply updates immediately.
    }

    @Test
    fun inflatedOuterVersionIsRejectedBeforeItCanPinTheStore() {
        // A modified outer version must never prevent legitimate subsequent updates.
        val (pub, priv) = keyPair()
        val store = SignatureStore(verifier = SignatureVerifier(pub))
        val newDb = store.current().copy(version = base + 1)
        val signature = sign(priv, newDb)
        val inflated = SignedUpdate(version = 1L shl 40, payload = newDb, signatureBase64 = signature)
        val r = store.apply(inflated)
        assertTrue(r is ApplyResult.Rejected && r.reason.contains("not covered by signature"), r.toString())
        assertEquals(base, store.current().version, "A forged high version must not pin the store")
        // The original envelope remains valid.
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
        assertEquals(base, store.current().version) // Keep the previous version.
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
        // Preserve registered filesystems when applying a delta.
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
        assertTrue(db.filesystems.any { it.fsName == "susfs" }, "Keep the filesystems section when merging a delta")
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
        assertTrue(db.paths.any { it.id == "path.su.system" }) // Keep existing entries.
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
        // Distinguish invalid data from a verifier that is temporarily unavailable.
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
