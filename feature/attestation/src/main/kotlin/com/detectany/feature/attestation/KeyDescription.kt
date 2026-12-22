package com.detectany.feature.attestation

import java.security.cert.X509Certificate
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject

/**
 * Android key attestation extension schema. See
 * https://source.android.com/docs/security/features/keystore/attestation
 */
object KeyDescriptionParser {

    const val EXTENSION_OID = "1.3.6.1.4.1.11129.2.1.17"

    enum class SecurityLevel { SOFTWARE, TRUSTED_ENVIRONMENT, STRONGBOX }

    enum class VerifiedBootState { VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED }

    data class RootOfTrust(
        val verifiedBootKey: ByteArray,
        val deviceLocked: Boolean,
        val verifiedBootState: VerifiedBootState,
        val verifiedBootHash: ByteArray,
    )

    data class ApplicationId(
        val packageNames: List<String>,
        val signatureDigests: List<ByteArray>,
    )

    data class KeyDescription(
        val attestationVersion: Int,
        val attestationSecurityLevel: SecurityLevel,
        val keymasterVersion: Int,
        val attestationChallenge: ByteArray,
        val rootOfTrust: RootOfTrust?,
        val osVersion: Int?,
        val osPatchLevel: Int?,
        val vendorPatchLevel: Int?,
        val bootPatchLevel: Int?,
        val keySize: Int?,
        val attestationApplicationId: ApplicationId?,
    ) {
        val hardwareBacked: Boolean
            get() = attestationSecurityLevel != SecurityLevel.SOFTWARE
    }

    internal const val PROVISIONING_OID = "1.3.6.1.4.1.11129.2.1.30"

    /** AndroidKeyStore supplies leaf-first chains. Only the root-nearest extension is authoritative. */
    fun parseFirstFromChain(chain: List<X509Certificate>): Pair<X509Certificate, KeyDescription>? {
        val index = chain.indexOfLast { it.getExtensionValue(EXTENSION_OID) != null }
        if (index < 0) return null
        val provisioning = chain.indexOfLast { it.getExtensionValue(PROVISIONING_OID) != null }
        if (provisioning >= 0 && provisioning != index + 1) return null
        val cert = chain[index]
        val ext = cert.getExtensionValue(EXTENSION_OID)
        val octets = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(ext)).octets
        return cert to parse(octets)
    }

    fun parse(bytes: ByteArray): KeyDescription {
        val seq = ASN1Sequence.getInstance(bytes)
        var i = 0
        val attestationVersion = ASN1Integer.getInstance(seq.getObjectAt(i++)).intValueExact()
        val attestationSecurityLevel = level(ASN1Enumerated.getInstance(seq.getObjectAt(i++)).intValueExact())
        val keymasterVersion = ASN1Integer.getInstance(seq.getObjectAt(i++)).intValueExact()
        // Skip unused Keymaster fields while maintaining sequence alignment.
        i++
        val challenge = ASN1OctetString.getInstance(seq.getObjectAt(i++)).octets
        // uniqueId
        i++
        val softwareEnforced = ASN1Sequence.getInstance(seq.getObjectAt(i++))
        val teeEnforced = ASN1Sequence.getInstance(seq.getObjectAt(i))
        fun fields(list: ASN1Sequence) = list.filterIsInstance<org.bouncycastle.asn1.ASN1TaggedObject>()
            .associateBy { it.tagNo }
        val software = fields(softwareEnforced)
        val holder = if (attestationSecurityLevel == SecurityLevel.SOFTWARE) software else fields(teeEnforced)
        val rot = holder[704]?.let { runCatching { parseRootOfTrust(ASN1Sequence.getInstance(it, true)) }.getOrNull() }
        val app = software[709]?.let {
            runCatching {
                val encoded = ASN1OctetString.getInstance(it, true).octets
                parseApplicationId(ASN1Sequence.getInstance(encoded))
            }.getOrNull()
        }

        return KeyDescription(
            attestationVersion = attestationVersion,
            attestationSecurityLevel = attestationSecurityLevel,
            keymasterVersion = keymasterVersion,
            attestationChallenge = challenge,
            rootOfTrust = rot,
            osVersion = taggedInt(holder, 705),
            osPatchLevel = taggedInt(holder, 706),
            vendorPatchLevel = taggedInt(holder, 718),
            bootPatchLevel = taggedInt(holder, 719),
            keySize = taggedInt(holder, 3),
            attestationApplicationId = app,
        )
    }

    /**
     * Parse each schema field defensively. Return null for a malformed extension.
     */
    private fun parseRootOfTrust(seq: ASN1Sequence): RootOfTrust {
        require(seq.size() in 3..4)
        val deviceLocked = org.bouncycastle.asn1.ASN1Boolean.getInstance(seq.getObjectAt(1)).isTrue
        return RootOfTrust(
            verifiedBootKey = ASN1OctetString.getInstance(seq.getObjectAt(0)).octets,
            deviceLocked = deviceLocked,
            verifiedBootState = VerifiedBootState.entries[ASN1Enumerated.getInstance(seq.getObjectAt(2)).intValueExact()],
            verifiedBootHash = if (seq.size() == 3) byteArrayOf() else ASN1OctetString.getInstance(seq.getObjectAt(3)).octets,
        )
    }

    /** Treat unsupported vendor tag shapes as unavailable. */
    internal fun taggedInt(holder: Map<Int, org.bouncycastle.asn1.ASN1TaggedObject>, tag: Int): Int? =
        holder[tag]?.let { t -> runCatching { ASN1Integer.getInstance(t, true).intValueExact() }.getOrNull() }

    private fun parseApplicationId(seq: ASN1Sequence): ApplicationId {
        val packageInfos = ASN1Set.getInstance(seq.getObjectAt(0))
        val sigDigests = ASN1Set.getInstance(seq.getObjectAt(1))
        val names = buildList {
            for (el in packageInfos) {
                val info = ASN1Sequence.getInstance(el)
                add(String(ASN1OctetString.getInstance(info.getObjectAt(0)).octets, Charsets.UTF_8))
            }
        }
        val digests = buildList {
            for (el in sigDigests) add(ASN1OctetString.getInstance(el).octets)
        }
        return ApplicationId(names, digests)
    }

    private fun level(v: Int): SecurityLevel = when (v) {
        0 -> SecurityLevel.SOFTWARE
        1 -> SecurityLevel.TRUSTED_ENVIRONMENT
        2 -> SecurityLevel.STRONGBOX
        else -> throw IllegalArgumentException("unknown security level $v")
    }

    // Construct test values for unit tests and replay.

    fun buildTestExtension(
        challenge: ByteArray,
        securityLevel: SecurityLevel,
        deviceLocked: Boolean,
        bootState: VerifiedBootState,
        packageName: String? = null,
        osPatchLevel: Int? = null,
        signerDigest: ByteArray? = ByteArray(32),
    ): ByteArray {
        val v = ASN1EncodableVector()
        v.add(ASN1Integer(300))          // attestationVersion (Keymaster 3+)
        v.add(ASN1Enumerated(securityLevel.ordinal))
        v.add(ASN1Integer(300))          // keymasterVersion
        v.add(ASN1Enumerated(securityLevel.ordinal)) // keymasterSecurityLevel
        v.add(DEROctetString(challenge))
        v.add(DEROctetString(byteArrayOf()))         // uniqueId
        val software = ASN1EncodableVector()

        val tee = ASN1EncodableVector()
        val fields = if (securityLevel == SecurityLevel.SOFTWARE) software else tee
        fields.add(DERTaggedObject(3, ASN1Integer(256)))
        val rot = ASN1EncodableVector()
        rot.add(DEROctetString("vbkey".toByteArray()))
        rot.add(if (deviceLocked) org.bouncycastle.asn1.ASN1Boolean.TRUE else org.bouncycastle.asn1.ASN1Boolean.FALSE)
        rot.add(ASN1Enumerated(bootState.ordinal))
        rot.add(DEROctetString("vbhash".toByteArray()))
        fields.add(DERTaggedObject(704, DERSequence(rot)))
        osPatchLevel?.let { fields.add(DERTaggedObject(706, ASN1Integer(it.toLong()))) }
        if (packageName != null) {
            val pkg = ASN1EncodableVector()
            val pkgInfo = ASN1EncodableVector()
            pkgInfo.add(DEROctetString(packageName.toByteArray(Charsets.UTF_8)))
            pkgInfo.add(ASN1Integer(1))
            pkg.add(DERSequence(pkgInfo))
            val sigs = ASN1EncodableVector()
            signerDigest?.let { sigs.add(DEROctetString(it)) }
            val appId = ASN1EncodableVector()
            appId.add(DERSet(pkg))
            appId.add(DERSet(sigs))
            software.add(DERTaggedObject(709, DEROctetString(DERSequence(appId).encoded)))
        }
        v.add(DERSequence(software))
        v.add(DERSequence(tee))
        return DERSequence(v).encoded
    }
}
