package com.detectany.feature.attestation

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.cert.X509Certificate
import org.bouncycastle.util.encoders.Hex

/** Negative evidence only. Neither certificate is a trust anchor. */
internal class SoftwareAttestationChain(
    private val intermediateSha256: String,
    private val rootSha256: String,
) {
    companion object {
        // SHA-256 over DER of kEcAttestCert and kEcAttestRootCert respectively.
        // https://android.googlesource.com/platform/system/keymaster/+/android-9.0.0_r30/contexts/soft_attestation_cert.cpp
        val AOSP_EC = SoftwareAttestationChain(
            "b98b2d687c24434b0ffa20eb889e180fe2d514883d695484ebb4ff83a6639b9b",
            "51d496ad4664190fbdaf1ad987278efa35d6fbf52e50a9c34ded8395477ede5c",
        )
    }

    fun matches(chain: List<X509Certificate>): Boolean {
        if (chain.size != 3) return false
        val (leaf, intermediate, root) = chain
        return try {
            if (digest(root) != rootSha256 || digest(intermediate) != intermediateSha256) return false
            if (leaf.basicConstraints >= 0 || intermediate.basicConstraints < 0 || root.basicConstraints < 0 ||
                leaf.issuerX500Principal != intermediate.subjectX500Principal ||
                intermediate.issuerX500Principal != root.subjectX500Principal ||
                root.issuerX500Principal != root.subjectX500Principal) return false

            // Verify provenance even when the intermediate is expired. PKIX rejection still stands.
            root.verify(root.publicKey)
            intermediate.verify(root.publicKey)
            leaf.verify(intermediate.publicKey)
            true
        } catch (_: GeneralSecurityException) {
            false
        }
    }

    private fun digest(cert: X509Certificate): String =
        Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(cert.encoded))
}
