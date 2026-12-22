package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/** Opt in with -e systemCaInventory 1. Read cache/system-ca.json via run-as and remove it after inspection. */
class SystemCaInventoryTest {
    private val utc = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }

    private fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(Locale.ROOT, it) }

    private fun describe(cert: X509Certificate): JSONObject {
        val key = cert.publicKey
        val bits = when (key) {
            is RSAPublicKey -> key.modulus.bitLength()
            is ECPublicKey -> key.params.curve.field.fieldSize
            else -> null
        }
        return JSONObject()
            .put("subject", cert.subjectX500Principal.name)
            .put("issuer", cert.issuerX500Principal.name)
            .put("serialHex", cert.serialNumber.toString(16))
            .put("notBefore", utc.format(cert.notBefore))
            .put("notAfter", utc.format(cert.notAfter))
            .put("isCA", cert.basicConstraints >= 0)
            .put("keyAlgorithm", key.algorithm)
            .put("keyBits", bits)
            .put("signature", cert.sigAlgName)
            .put("spkiSha256", digest(key.encoded))
            .put("sources", JSONArray())
    }

    @Test
    fun exportSystemRoots() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("systemCaInventory") == "1")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val output = File(context.cacheDir, "system-ca.json")
        check(!output.exists()) { "Remove the previous private inventory first" }
        val roots = sortedMapOf<String, JSONObject>()
        val status = JSONObject()
        fun record(cert: X509Certificate, source: String) {
            val fingerprint = digest(cert.encoded)
            roots.getOrPut(fingerprint) { describe(cert) }.getJSONArray("sources").put(source)
        }

        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val aliases = store.aliases().asSequence().filter { it.startsWith("system:") }.sorted().toList()
        for (alias in aliases) {
            val cert = checkNotNull(store.getCertificate(alias) as? X509Certificate)
            record(cert, alias)
        }
        status.put("systemAliases", aliases.size)

        val factory = CertificateFactory.getInstance("X.509")
        val fileName = Regex("[0-9a-fA-F]{8}\\.[0-9]+")
        for ((source, path) in mapOf(
            "conscrypt" to "/apex/com.android.conscrypt/cacerts",
            "partition" to "/system/etc/security/cacerts",
        )) {
            val files = File(path).listFiles()
            if (files == null) {
                status.put(source, "unavailable")
                continue
            }
            var parsed = 0
            var failed = 0
            for (file in files.sortedBy { it.name }) {
                if (!fileName.matches(file.name) || !file.isFile) continue
                try {
                    val cert = file.inputStream().buffered().use { factory.generateCertificate(it) }
                    record(cert as X509Certificate, "$source:${file.name}")
                    parsed++
                } catch (_: IOException) {
                    failed++
                } catch (_: CertificateException) {
                    failed++
                }
            }
            status.put(source, JSONObject().put("parsed", parsed).put("failed", failed)
                .put("skipped", files.size - parsed - failed))
        }
        val report = JSONObject().put("capturedUtc", utc.format(java.util.Date()))
            .put("status", status).put("bySha256", JSONObject(roots))
        output.writeText(report.toString(2))
        assertTrue("No system aliases available", aliases.isNotEmpty())
    }
}
