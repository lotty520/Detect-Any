package com.detectany.feature.attestation

import java.security.GeneralSecurityException
import java.security.cert.TrustAnchor
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Verify certificate evidence and compare attested values with independent device claims.
 */
/**
 * Use the configured set of anchors during root rotation.
 */
class RootAnchorStore(private val fetcher: (String) -> String? = { null }) {
    private val url get() = "https://android.googleapis.com/attestation/root"

    data class AnchorResult(
        val roots: List<java.security.cert.X509Certificate>,
        val source: String,
    )

    fun loadDynamic(): AnchorResult? = runCatching {
        val body = fetcher(url) ?: return@runCatching null
        val pems = Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----")
            .findAll(body).map { it.value }.toList()
        if (pems.isEmpty()) return@runCatching null
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        val roots = pems.mapNotNull { pem ->
            runCatching {
                cf.generateCertificate(java.io.ByteArrayInputStream(pem.toByteArray()))
                    as java.security.cert.X509Certificate
            }.getOrNull()
        }
        if (roots.isEmpty()) null else AnchorResult(roots, "dynamic")
    }.getOrNull()
}

class AttestationVerifier internal constructor(
    /** Inject the trusted Google roots. */
    private val roots: List<X509Certificate>,
    private val softwareChain: SoftwareAttestationChain,
) {
    constructor(roots: List<X509Certificate>) : this(roots, SoftwareAttestationChain.AOSP_EC)

    sealed interface Verdict {
        /** Trusted hardware-backed chain without a known revocation. */
        data class Trusted(val description: KeyDescriptionParser.KeyDescription) : Verdict

        /** A valid software chain does not establish hardware state. */
        data class SoftwareBacked(val description: KeyDescriptionParser.KeyDescription) : Verdict

        /** A listed serial is independent revocation evidence. */
        data class Revoked(val cert: X509Certificate, val serialHex: String) : Verdict

        /** Report integrity failures separately from unavailable evidence. */
        data class Rejected(
            val reason: String,
            /** Untrusted declaration from a request-bound leaf on a known software chain. */
            val softwareRootClaim: KeyDescriptionParser.SecurityLevel? = null,
        ) : Verdict
    }

    /**
     * Apply the provisioning policy only when the launch API establishes eligibility.
     */
    data class RkpPolicy(val firstApiLevel: Int? = null) {
        val isRkpOnlyDevice: Boolean get() = (firstApiLevel ?: 0) >= 36
    }

    fun verify(
        chain: List<X509Certificate>,
        expectedChallenge: ByteArray? = null,
        expectedPackageName: String? = null,
        revokedSerials: Set<String> = emptySet(),
        rkpPolicy: RkpPolicy = RkpPolicy(),
        expectedSignerDigest: ByteArray? = null,
    ): Verdict {
        if (roots.isEmpty()) return Verdict.Rejected("no trust anchors configured")
        if (chain.isEmpty()) return Verdict.Rejected("empty chain")

        val pathError = validateChainToAnchors(chain)
        if (pathError != null) {
            // Only inspect rejected evidence for the exact software issuer pair and a complete request.
            if (expectedChallenge == null || expectedChallenge.isEmpty() || expectedPackageName.isNullOrBlank() ||
                expectedSignerDigest?.size != 32 || !softwareChain.matches(chain) ||
                chain.count { it.getExtensionValue(KeyDescriptionParser.EXTENSION_OID) != null } != 1
            ) return Verdict.Rejected(pathError)
        }

        val parsed = parseExtension(chain)
            ?: return Verdict.Rejected(pathError ?: "missing or malformed attestation extension")
        val desc = parsed.second

        // Compare the returned challenge.
        if (expectedChallenge != null && !desc.attestationChallenge.contentEquals(expectedChallenge)) {
            return Verdict.Rejected("challenge mismatch")
        }

        if (expectedPackageName != null || expectedSignerDigest != null) {
            val appId = desc.attestationApplicationId
                ?: return Verdict.Rejected("missing application identity")
            if (expectedPackageName.isNullOrBlank() || expectedPackageName !in appId.packageNames) {
                return Verdict.Rejected("attestationApplicationId mismatch (relay suspected)")
            }
            if (expectedSignerDigest?.size != 32 ||
                appId.signatureDigests.none { it.contentEquals(expectedSignerDigest) }) {
                return Verdict.Rejected("missing or mismatched application signer")
            }
        }

        // A matched software issuer can explain a rejection, never turn it into a trusted verdict.
        if (pathError != null) {
            val claim = desc.attestationSecurityLevel.takeIf { parsed.first == chain.first() && desc.hardwareBacked }
            return Verdict.Rejected(pathError, claim)
        }

        // Check the serial number of every certificate.
        for (cert in chain) {
            val serial = cert.serialNumber.toString(16).lowercase()
            if (serial in revokedSerials) {
                return Verdict.Revoked(cert, serial)
            }
        }

        // Apply the root type constraint on devices requiring remote key provisioning.
        if (desc.hardwareBacked && rkpPolicy.isRkpOnlyDevice) {
            val isRkpChain = chain.any { cert ->
                cert.publicKey.algorithm == "EC" && cert.sigAlgName.contains("384")
            }
            if (!isRkpChain) {
                return Verdict.Rejected(
                    "RKP-only device (first_api_level=${rkpPolicy.firstApiLevel}) presented non-RKP RSA chain " +
                        "— Android 16 launch devices exclusively use ECDSA P-384 RKP; RSA chain is a spoof signal",
                )
            }
        }

        return if (desc.hardwareBacked) Verdict.Trusted(desc) else Verdict.SoftwareBacked(desc)
    }

    private fun parseExtension(chain: List<X509Certificate>) = try {
        KeyDescriptionParser.parseFirstFromChain(chain)
    } catch (_: java.io.IOException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IndexOutOfBoundsException) {
        null
    } catch (_: ArithmeticException) {
        null
    }

    /** Compare boot state, patch level and StrongBox claims with independent observations. */
    data class CrossInput(
        val claimedBootloaderLocked: Boolean? = null,
        val claimedPatchLevelYymm: Int? = null,
        /** Model-specific hardware capability data. */
        val strongBoxCapableModels: Map<String, Boolean> = emptyMap(),
        val claimedModel: String? = null,
        val claimedBootState: String? = null,
    ) {
        companion object {
            fun fromSystem(model: String?, flashLocked: String?, patch: String?, bootState: String? = null): CrossInput {
                val locked = when (flashLocked) {
                    "1" -> true
                    "0" -> false
                    else -> null
                }
                val month = patch?.takeIf { it.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")) }?.let {
                    val date = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
                    date.isLenient = false
                    if (date.parse(it, java.text.ParsePosition(0)) == null) null
                    else it.take(7).replace("-", "").toInt()
                }
                return CrossInput(locked, month, claimedModel = model, claimedBootState = bootState)
            }
        }
    }

    private fun validMonth(value: Int) = value in 100001..999912 && value % 100 in 1..12

    data class CrossAnomaly(val kind: String, val detail: String)

    fun crossCheck(desc: KeyDescriptionParser.KeyDescription, input: CrossInput): List<CrossAnomaly> = buildList {
        val rot = desc.rootOfTrust
        if (rot != null) {
            if (input.claimedBootState == "green" && rot.verifiedBootState !in listOf(
                    KeyDescriptionParser.VerifiedBootState.VERIFIED,
                    KeyDescriptionParser.VerifiedBootState.SELF_SIGNED,
                )
            ) {
                add(CrossAnomaly("verified_boot_state", "System reports green boot, but attestation reports ${rot.verifiedBootState}"))
            }
            input.claimedBootloaderLocked?.let { claimed ->
                if (claimed && !rot.deviceLocked) {
                    add(CrossAnomaly("bootloader_lock_mismatch", "System reports a locked device, but attestation reports deviceLocked=false"))
                }
            }
        }
        input.claimedPatchLevelYymm?.let { claimed ->
            val attested = desc.osPatchLevel
            if (attested != null && validMonth(attested) && validMonth(claimed) && attested > claimed) {
                add(CrossAnomaly("patch_level_future", "Attested patch level $attested is newer than the reported system level $claimed"))
            }
        }
        if (desc.attestationSecurityLevel == KeyDescriptionParser.SecurityLevel.STRONGBOX) {
            val model = input.claimedModel
            if (model != null && input.strongBoxCapableModels[model] == false) {
                add(CrossAnomaly("strongbox_capability_mismatch", "StrongBox claimed for a model without known support: $model"))
            }
        }
    }

    /** Older devices can return the previous self-signed certificate for a renewed RSA anchor. */
    private fun legacyRsaAnchor(
        tail: X509Certificate,
        eligible: List<X509Certificate>,
        now: Date,
    ): X509Certificate? {
        if (tail.publicKey.algorithm != "RSA" || !tail.notAfter.before(now) ||
            tail.subjectX500Principal != tail.issuerX500Principal || tail.basicConstraints < 0 ||
            tail.keyUsage?.getOrNull(5) == false
        ) return null
        val pinned = eligible.firstOrNull {
            !it.notAfter.before(now) && it.subjectX500Principal == tail.subjectX500Principal &&
                it.publicKey.encoded.contentEquals(tail.publicKey.encoded)
        } ?: return null
        return try {
            tail.verify(pinned.publicKey)
            pinned
        } catch (_: GeneralSecurityException) {
            null
        }
    }

    private fun validateChainToAnchors(chain: List<X509Certificate>): String? {
        val now = Date()
        val eligible = roots.filter {
            !now.before(it.notBefore) && (!now.after(it.notAfter) || it.publicKey.algorithm == "RSA")
        }
        val tail = chain.last()
        val included = eligible.firstOrNull { it == tail } ?: legacyRsaAnchor(tail, eligible, now)
        // A configured anchor is a PKIX input. Every certificate below it must pass full validation.
        val path = if (included == null) chain else chain.dropLast(1)
        if (path.isEmpty() || eligible.isEmpty()) return "missing attested key or eligible trust anchor"
        val anchors = if (included == null) eligible else listOf(included)
        return try {
            val params = PKIXParameters(anchors.map { TrustAnchor(it, null) }.toSet()).apply {
                isRevocationEnabled = false // CrlStore checks the Android status list separately.
                date = now
            }
            val cp = CertificateFactory.getInstance("X.509").generateCertPath(path)
            CertPathValidator.getInstance("PKIX").validate(cp, params)
            null
        } catch (e: GeneralSecurityException) {
            "chain validation failed (${e.javaClass.simpleName})"
        }
    }
}
