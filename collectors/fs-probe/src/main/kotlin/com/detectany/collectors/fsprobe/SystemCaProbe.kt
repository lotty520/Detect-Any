package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import java.security.KeyStore
import com.detectany.core.nativeplatform.views.readSystemCertificates
import javax.security.auth.x500.X500Principal

internal const val CONSCRYPT_CA = "/apex/com.android.conscrypt/cacerts"
internal const val PARTITION_CA = "/system/etc/security/cacerts"

internal class SystemCaScan(val profiles: Set<String>, val complete: Boolean) {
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
}

internal fun scanSystemCas(store: KeyStore, match: (X500Principal) -> String?): SystemCaScan {
    val observation = readSystemCertificates(store, match)
    return SystemCaScan(observation.profiles, observation.complete)
}
