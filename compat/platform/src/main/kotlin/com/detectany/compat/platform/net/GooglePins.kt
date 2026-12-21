package com.detectany.compat.platform.net

/**
 * Review Google trust pins when roots rotate. Source: https://pki.goog/roots.pem
 */
object GooglePins {
    const val HOST_ANDROID_GOOGLEAPIS = "android.googleapis.com"

    val GTS_ROOT_SPKI = listOf(
        "sha256/hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=", // GTS Root R1
        "sha256/Vfd95BwDeSQo+NUYxVEEIlvkOlWY2SalKK1lPhzOx78=", // GTS Root R2
        "sha256/QXnt2YHvdHR3tJYmQIr0Paosp6t/nggsEGD4QJZ3Q0g=", // GTS Root R3
        "sha256/mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=", // GTS Root R4
    )

    /** Pins for the Android attestation host. */
    fun forAndroidGoogleApis(): Map<String, List<String>> = mapOf(HOST_ANDROID_GOOGLEAPIS to GTS_ROOT_SPKI)
}
