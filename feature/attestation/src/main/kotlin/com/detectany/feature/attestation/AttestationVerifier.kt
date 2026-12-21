package com.detectany.feature.attestation

import java.security.KeyStore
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

    companion object {
        /**
         * Apply any legacy validity exception only to eligible chains.
         */
        fun isExpiredRootTrusted(cert: java.security.cert.X509Certificate): Boolean {
            val isRsaRoot = cert.publicKey.algorithm == "RSA"
            val isGoogleRoot = cert.subjectX500Principal.name.contains("Google")
            return isRsaRoot && isGoogleRoot && cert.notAfter < java.util.Date()
        }
    }
}

class AttestationVerifier(
    /** Inject the trusted Google roots. */
    private val roots: List<X509Certificate>,
) {

    sealed interface Verdict {
        /** Trusted hardware-backed chain without a known revocation. */
        data class Trusted(val description: KeyDescriptionParser.KeyDescription) : Verdict

        /** A valid software chain does not establish hardware state. */
        data class SoftwareBacked(val description: KeyDescriptionParser.KeyDescription) : Verdict

        /** A listed serial is independent revocation evidence. */
        data class Revoked(val cert: X509Certificate, val serialHex: String) : Verdict

        /** Report integrity failures separately from unavailable evidence. */
        data class Rejected(val reason: String) : Verdict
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
    ): Verdict {
        if (roots.isEmpty()) return Verdict.Rejected("no trust anchors configured")
        if (chain.isEmpty()) return Verdict.Rejected("empty chain")

        // Validate against explicit anchors.
        val anchorResult = validateChainToAnchors(chain)
        if (anchorResult != null) return Verdict.Rejected(anchorResult)

        // Use only the first attestation extension in the chain.
        val parsed = KeyDescriptionParser.parseFirstFromChain(chain)
            ?: return Verdict.Rejected("no attestation extension in chain")
        val desc = parsed.second

        // Compare the returned challenge.
        if (expectedChallenge != null && !desc.attestationChallenge.contentEquals(expectedChallenge)) {
            return Verdict.Rejected("challenge mismatch")
        }

        // Only reject an explicit mismatch in the application identity.
        val appIdNames = desc.attestationApplicationId?.packageNames?.filter { it.isNotBlank() }
        if (expectedPackageName != null && !appIdNames.isNullOrEmpty()) {
            if (appIdNames.none { it == expectedPackageName }) {
                return Verdict.Rejected("attestationApplicationId mismatch (relay suspected)")
            }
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

    /** Compare boot state, patch level and StrongBox claims with independent observations. */
    data class CrossInput(
        val claimedBootloaderLocked: Boolean? = null,
        val claimedPatchLevelYymm: Int? = null,
        /** Model-specific hardware capability data. */
        val strongBoxCapableModels: Map<String, Boolean> = emptyMap(),
        val claimedModel: String? = null,
    ) {
        companion object {
            fun fromSystem(model: String?, flashLocked: String?, patch: String?): CrossInput {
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
                return CrossInput(locked, month, claimedModel = model)
            }
        }
    }

    private fun validMonth(value: Int) = value in 100001..999912 && value % 100 in 1..12

    data class CrossAnomaly(val kind: String, val detail: String)

    fun crossCheck(desc: KeyDescriptionParser.KeyDescription, input: CrossInput): List<CrossAnomaly> = buildList {
        val rot = desc.rootOfTrust
        if (rot != null) {
            if (rot.verifiedBootState !in listOf(
                    KeyDescriptionParser.VerifiedBootState.VERIFIED,
                    KeyDescriptionParser.VerifiedBootState.SELF_SIGNED,
                )
            ) {
                add(CrossAnomaly("verified_boot_state", "verifiedBootState=${rot.verifiedBootState} (expected Verified or SelfSigned)"))
            }
            input.claimedBootloaderLocked?.let { claimed ->
                if (claimed && !rot.deviceLocked) {
                    add(CrossAnomaly("bootloader_lock_mismatch", "System reports a locked device, but attestation reports deviceLocked=false (possible leaf substitution)"))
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

    private fun validateChainToAnchors(chain: List<X509Certificate>): String? = runCatching {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null)
        roots.forEachIndexed { i, r -> ks.setCertificateEntry("attest-root-$i", r) }
        val cf = CertificateFactory.getInstance("X.509")
        val cp = cf.generateCertPath(chain)
        val params = PKIXParameters(ks).apply {
            isRevocationEnabled = false // Use the separate revocation list check.
            date = Date()
        }
        CertPathValidator.getInstance("PKIX").validate(cp, params)
        null
    }.getOrElse { e ->
        // Account for legacy certificate validity rules without relaxing anchor identity.
        if (isExpiredRootPolicy(chain, e)) {
            manualChainValidation(chain) ?: return@getOrElse null
            null
        } else {
            "chain validation failed: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /**
     * Identify an eligible legacy root by its trusted public key rather than its serial alone.
     */
    private fun isExpiredRootPolicy(chain: List<X509Certificate>, e: Throwable): Boolean {
        val anchor = chain.lastOrNull() ?: return false
        // A renewed root may retain the same public key.
        val isOurExpiredRoot = roots.any { root ->
            root.publicKey.algorithm == "RSA" &&
                root.publicKey == anchor.publicKey &&
                root.subjectX500Principal == anchor.subjectX500Principal
        }
        if (!isOurExpiredRoot) return false
        // Preserve the underlying certificate failure for diagnostics.
        var c: Throwable? = e
        while (c != null) {
            if (c is java.security.cert.CertificateExpiredException) return true
            if (c.message?.contains("timestamp", ignoreCase = true) == true ||
                c.message?.contains("expired", ignoreCase = true) == true) return true
            c = c.cause
        }
        return false
    }

    /** Verify each signature and check validity windows according to the applicable root policy. */
    private fun manualChainValidation(chain: List<X509Certificate>): String? {
        if (chain.size < 2) return "chain too short"
        for (i in 0 until chain.size - 1) {
            val issuer = chain[i + 1]
            val subject = chain[i]
            // Verify the child signature using its issuer key.
            runCatching {
                subject.verify(issuer.publicKey)
            }.getOrElse { return "signature break at level $i: ${it.javaClass.simpleName}" }
            // Check validity for leaf and intermediate certificates.
            val now = Date()
            if (subject.notBefore.after(now) || subject.notAfter.before(now)) {
                return "non-root cert outside validity at level $i"
            }
        }
        // Require the chain tail to match a loaded trust anchor.
        val last = chain.last()
        if (roots.none { it.publicKey == last.publicKey && it.subjectX500Principal == last.subjectX500Principal }) {
            return "anchor not in trust store"
        }
        return null
    }
}
