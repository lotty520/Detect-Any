package com.detectany.compat.platform.net

/**
 * Google 自有根（GTS Root R1–R4）的 SPKI pin —— 用于钉住处于公共 WebPKI 体系内的 Google 固定端点
 * （目前：android.googleapis.com 的 keybox 吊销列表）。
 *
 * 来源：https://pki.goog/roots.pem，2026-12-14 实测计算 sha256(SPKI DER)。
 * 当日 android.googleapis.com 下发链：leaf → WE2 → GTS Root R4（交叉签名）→ 命中 R4。
 * pin 命中条件是链上任一证书的公钥摘要相符（含服务端下发的交叉签名根、平台补入的信任锚），
 * 所以钉在根层不随 Google 的中间 CA 轮换而失效。
 *
 * 轮换风险（已知取舍）：Google 若改用不在本集合内的根密钥，握手失败 → 调用方把吊销检查
 * 标记为不可用（显式降级），而不是静默接受任意系统信任的 CA。届时需随版本更新本集合。
 */
object GooglePins {
    const val HOST_ANDROID_GOOGLEAPIS = "android.googleapis.com"

    val GTS_ROOT_SPKI = listOf(
        "sha256/hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=", // GTS Root R1
        "sha256/Vfd95BwDeSQo+NUYxVEEIlvkOlWY2SalKK1lPhzOx78=", // GTS Root R2
        "sha256/QXnt2YHvdHR3tJYmQIr0Paosp6t/nggsEGD4QJZ3Q0g=", // GTS Root R3
        "sha256/mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=", // GTS Root R4
    )

    /** 钉住 [HOST_ANDROID_GOOGLEAPIS] 的 pin 表（[SecureChannel.platformPinned] 入参形态）。 */
    fun forAndroidGoogleApis(): Map<String, List<String>> = mapOf(HOST_ANDROID_GOOGLEAPIS to GTS_ROOT_SPKI)
}
