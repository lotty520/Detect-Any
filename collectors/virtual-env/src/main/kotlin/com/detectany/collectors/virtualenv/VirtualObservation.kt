package com.detectany.collectors.virtualenv

import com.detectany.core.model.UserEnvironment

/** Local pattern positions only. No property values, identifiers or sensor readings. */
class VirtualObservation internal constructor() {
    var builds = 0
        internal set
    var qemu = false
        internal set
    var cuttlefish = false
        internal set
    var avd = false
        internal set
    var hardware = 0
        internal set
    var arm = false
        internal set
    var x86 = false
        internal set
    var sensors = false
        internal set
    var goldfish = false
        internal set
    var accel = false
        internal set
    var gyro = false
        internal set
    var telephony = false
        internal set
    var samples = 0
        internal set
    var spanMs = 0L
        internal set
    var constant = false
        internal set
    var userType = UserEnvironment.Type.UNKNOWN
        internal set
    var basis = UserEnvironment.Basis.UNKNOWN
        internal set
    var visible: Int? = null
        internal set
    var missing: Boolean? = null
        internal set
    var mismatch: Boolean? = null
        internal set
    var path: Boolean? = null
        internal set
    var gl: Int? = null
        internal set
}
