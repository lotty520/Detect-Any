package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

internal const val CONSCRYPT_CA = "/apex/com.android.conscrypt/cacerts"
internal const val PARTITION_CA = "/system/etc/security/cacerts"

internal data class SystemCaScan(val findings: List<Finding>, val complete: Boolean)

/** FR-004: resolve only system entries. An alias is a lookup key, never evidence. */
internal fun scanSystemCas(store: KeyStore, match: (X500Principal) -> String?): SystemCaScan {
    val profiles = sortedSetOf<String>()
    var read = false
    var failed = false
    for (alias in store.aliases()) {
        if (!alias.startsWith("system:")) continue
        if (Thread.currentThread().isInterrupted) {
            failed = true
            break
        }
        try {
            val cert = store.getCertificate(alias) as? X509Certificate
            if (cert == null) {
                failed = true
                continue
            }
            read = true
            if (cert.basicConstraints < 0 || cert.subjectX500Principal != cert.issuerX500Principal) continue
            match(cert.subjectX500Principal)?.let { profiles.add(it) }
        } catch (_: java.security.KeyStoreException) {
            failed = true
        } catch (_: RuntimeException) {
            // Android providers and malformed distinguished names can fail on a single entry.
            failed = true
        }
    }
    val findings = profiles.map { profile ->
        Finding(
            ruleId = "system_ca.$profile",
            collector = CollectorId.C2_MOUNT,
            confidence = Confidence.C,
            category = Finding.Category.NETWORK_MITM,
            framework = profile,
            detail = "System trust store contains a CA matching the $profile profile. Traffic interception is unconfirmed.",
            raw = mapOf("evidence" to "system_ca_profile"),
        )
    }
    return SystemCaScan(findings, read && !failed)
}
