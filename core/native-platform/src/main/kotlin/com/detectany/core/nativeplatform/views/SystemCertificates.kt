package com.detectany.core.nativeplatform.views

import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

class SystemCertificates(val profiles: Set<String>, val complete: Boolean)

/** FR-004: resolve only system entries. An alias is a lookup key, never evidence. */
fun readSystemCertificates(store: KeyStore, match: (X500Principal) -> String?): SystemCertificates {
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
    return SystemCertificates(profiles, read && !failed)
}
