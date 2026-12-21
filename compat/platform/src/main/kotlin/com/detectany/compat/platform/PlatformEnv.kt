package com.detectany.compat.platform

/**
 * Capture platform inputs in a JVM model for matrix tests.
 */
data class PlatformEnv(
    val apiLevel: Int,
    val targetSdk: Int,
    val kernel: KernelVersion?,
)
