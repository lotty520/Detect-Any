package com.detectany.app

import com.detectany.feature.attestation.AttestationVerifier
import com.detectany.feature.attestation.KeyDescriptionParser
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECKey
import java.security.interfaces.RSAKey
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.security.auth.x500.X500Principal

/** Ephemeral comparisons only. No certificate, serial, private key or digest leaves this process. */
internal class AttestationChainReview(
    private val roots: List<X509Certificate>,
    private val emit: (String) -> Unit,
) {
    private val day = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
    private val first = mutableListOf<X509Certificate>()

    // Public reference data only, never trust anchors. SHA-256 over DER and SubjectPublicKeyInfo.
    // https://android.googlesource.com/platform/system/keymaster/+/android-9.0.0_r30/contexts/soft_attestation_cert.cpp
    private data class Reference(val name: String, val cert: String, val spki: String)
    private val references = listOf(
        Reference(
            "kEcAttestCert",
            "b98b2d687c24434b0ffa20eb889e180fe2d514883d695484ebb4ff83a6639b9b",
            "f7d20ab04f01da6cbb6d1e3d9d00cd28495cb6f9a27ec85cf3e3e872d7c35878",
        ),
        Reference(
            "kEcAttestRootCert",
            "51d496ad4664190fbdaf1ad987278efa35d6fbf52e50a9c34ded8395477ede5c",
            "d5100c7942ef2e8310dc30ef82729680cf48d690735c3f68179a33c7c370f286",
        ),
    )

    private fun fingerprint(bytes: ByteArray) = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(Locale.ROOT, it) }

    private fun label(name: X500Principal): String {
        // Never print arbitrary DN values such as device-specific serialNumber attributes.
        val safe = setOf("Android Keystore Key", "Android Keystore", "Android", "Google", "Google LLC",
            "Google Inc", "Google Inc.", "Android Hardware Attestation Root", "Android Attestation Root",
            "Android Keystore Software Attestation Root", "Android Software Attestation Root",
            "Android Keystore Software Attestation Intermediate", "Android Software Attestation Intermediate")
        // RFC 2253 escapes commas and plus signs inside attribute values.
        val parts = Regex("""(?:\\.|[^\\,+])+""").findAll(name.getName(X500Principal.RFC2253))
        return parts.take(12).joinToString("/") { match ->
            val type = match.value.substringBefore('=').uppercase(Locale.ROOT).removePrefix("OID.")
            val value = match.value.substringAfter('=')
            when (type) {
                "2.5.4.5", "SERIALNUMBER" -> "serialNumber"
                "2.5.4.12", "TITLE" -> "title"
                "CN", "O", "OU", "C", "ST", "L" ->
                    if (value in safe) type + ":" + value.replace(' ', '_') else type
                else -> "other"
            }
        }
    }

    private fun signature(child: X509Certificate, parent: X509Certificate): String = try {
        child.verify(parent.publicKey)
        "valid"
    } catch (_: java.security.SignatureException) {
        "invalid"
    } catch (e: GeneralSecurityException) {
        e.javaClass.simpleName
    }

    private fun sameKey(a: X509Certificate, b: X509Certificate): Boolean {
        val sha = MessageDigest.getInstance("SHA-256")
        return sha.digest(a.publicKey.encoded).contentEquals(sha.digest(b.publicKey.encoded))
    }

    private fun validate(path: List<X509Certificate>, anchors: List<X509Certificate>): String {
        if (path.isEmpty()) return "empty"
        val params = PKIXParameters(anchors.map { TrustAnchor(it, null) }.toSet()).apply {
            isRevocationEnabled = false // Online status is a separate result of the parent test.
        }
        return try {
            val cp = CertificateFactory.getInstance("X.509").generateCertPath(path)
            CertPathValidator.getInstance("PKIX").validate(cp, params)
            "valid"
        } catch (e: CertPathValidatorException) {
            "${e.reason}@${e.index}"
        } catch (e: GeneralSecurityException) {
            e.javaClass.simpleName
        }
    }

    fun inspect(round: Int, chain: List<X509Certificate>, d: KeyDescriptionParser.KeyDescription,
                verdict: AttestationVerifier.Verdict) {
        if (first.isEmpty()) first.addAll(chain)
        val now = Date()
        val tail = chain.last()
        val selfSigned = tail.subjectX500Principal == tail.issuerX500Principal && signature(tail, tail) == "valid"
        // Structural control only. Its result never feeds back into the app's trust decision.
        val belowTail = if (selfSigned) validate(chain.dropLast(1), listOf(tail)) else "not-self-signed"
        val paths = chain.indices.joinToString(",") { validate(chain.take(it + 1), roots) }
        val stage = when {
            verdict !is AttestationVerifier.Verdict.Rejected -> "not-rejected"
            verdict.reason.startsWith("chain validation failed") -> "path"
            else -> "other"
        }
        emit("review=$round day=${day.format(now)} selfSigned=$selfSigned belowTail=$belowTail pinnedPrefixes=$paths rejectStage=$stage " +
            "attestationVersion=${d.attestationVersion} keymasterVersion=${d.keymasterVersion} keySize=${d.keySize}")
        chain.forEachIndexed { i, cert ->
            val issuer = chain.getOrNull(i + 1) ?: cert
            val previous = first.getOrNull(i)
            val matched = roots.filter { sameKey(it, cert) }.map { it.publicKey.algorithm }
            val der = fingerprint(cert.encoded)
            val spki = fingerprint(cert.publicKey.encoded)
            val certRef = references.singleOrNull { it.cert == der }?.name
            val keyRef = references.singleOrNull { it.spki == spki }?.name
            val key = cert.publicKey
            val bits = when (key) {
                is ECKey -> key.params.curve.field.fieldSize
                is RSAKey -> key.modulus.bitLength()
                else -> null
            }
            val validity = when {
                now.before(cert.notBefore) -> "future"
                now.after(cert.notAfter) -> "expired"
                else -> "current"
            }
            val usage = cert.keyUsage
            val extensions = (cert.criticalExtensionOIDs.orEmpty() + cert.nonCriticalExtensionOIDs.orEmpty())
                .sorted().take(16).joinToString(",") {
                    when (it) {
                        KeyDescriptionParser.EXTENSION_OID -> "keyAttestation"
                        "1.3.6.1.4.1.11129.2.1.30" -> "provisioning"
                        "2.5.29.14" -> "SKI"
                        "2.5.29.15" -> "keyUsage"
                        "2.5.29.19" -> "basicConstraints"
                        "2.5.29.35" -> "AKI"
                        "2.5.29.31" -> "CRLDistribution"
                        else -> "other"
                    }
                }
            emit("review=$round position=$i subject=${label(cert.subjectX500Principal)} issuer=${label(cert.issuerX500Principal)} " +
                "dnMatch=${cert.issuerX500Principal == issuer.subjectX500Principal} signature=${signature(cert, issuer)} " +
                "key=${key.algorithm}-$bits sigAlg=${cert.sigAlgName} validity=$validity " +
                "from=${day.format(cert.notBefore)} to=${day.format(cert.notAfter)} constraints=${cert.basicConstraints} " +
                "digitalSignature=${usage?.getOrNull(0)} certSign=${usage?.getOrNull(5)} unsupportedCritical=${cert.hasUnsupportedCriticalExtension()} " +
                "anchorKey=$matched aospCert=$certRef aospKey=$keyRef sameKeyAsFirst=${previous?.let { sameKey(it, cert) }} " +
                "sameCertAsFirst=${cert == previous} extensions=$extensions")
        }
    }
}
