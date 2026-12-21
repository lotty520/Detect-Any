package com.detectany.core.model

/**
 * Runtime request parameters must come from signature data.
 */
data class SupercallSpec(
    val family: String,
    val magic1: Long? = null,
    val magic2: Long? = null,
    val superkey: String? = null,
    val helloCmd: Long? = null,
    val helloMagic: Long? = null,
) {
    companion object {
        // prctl takes an int. Reject ordinary control operations and truncating values.
        val LEGACY_OPTION_RANGE = 0x8000_0000L..0xffff_ffffL
    }
}
