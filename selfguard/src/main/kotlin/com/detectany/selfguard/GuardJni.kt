package com.detectany.selfguard

import com.detectany.core.nativeplatform.NativePlatform

/** 自保护 native 桥（guard.cpp）。 */
object GuardJni {
    init { NativePlatform.ensureLoaded() }

    /** 还原构建基准，32 字节签名摘要和 4 字节 DEX 聚合 CRC。 */
    external fun decodeBaseline(encoded: ByteArray): ByteArray?

    /** 常数时间比较（抗时序侧信道）。 */
    external fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean

    /** 调试器探针：0 无 / 1 有 / -1 不可判定。 */
    external fun debuggerProbe(): Int
}
