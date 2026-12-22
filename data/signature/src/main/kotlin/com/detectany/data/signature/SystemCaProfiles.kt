package com.detectany.data.signature

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import javax.security.auth.x500.X500Principal

/** Match individual DN attributes, including multi-valued RDNs and escaped commas. */
class SystemCaProfiles(private val entries: List<SignatureDb.SystemCaEntry>) {
    fun match(subject: X500Principal): String? {
        val attributes = X500Name.getInstance(subject.encoded).getRDNs().flatMap { it.typesAndValues.asList() }
        fun single(oid: ASN1ObjectIdentifier): String? =
            (attributes.singleOrNull { it.type == oid }?.value as? ASN1String)?.string

        val cn = single(BCStyle.CN) ?: return null
        val organization = single(BCStyle.O) ?: return null
        // Keep absent, blank, repeated and non-string OUs distinct.
        val unit = if (attributes.none { it.type == BCStyle.OU }) "" else
            single(BCStyle.OU)?.takeIf { it.isNotBlank() } ?: return null
        return entries.singleOrNull { entry ->
            entry.framework.isNotBlank() && entry.commonName.isNotBlank() && organization.isNotBlank() &&
                organization == entry.organization && unit == entry.organizationalUnit &&
                (cn == entry.commonName ||
                    (entry.allowInstanceSuffix && cn.startsWith(entry.commonName + " (") && cn.endsWith(")") &&
                        cn.substring(entry.commonName.length + 2).dropLast(1).isNotBlank()))
        }?.framework
    }
}
