package com.detectany.collectors.fsprobe

import com.detectany.core.model.SignatureEntries

typealias MountViewProbe = com.detectany.core.nativeplatform.views.MountViewProbe
internal typealias MountNode = com.detectany.core.nativeplatform.views.MountNode

internal fun MountViewProbe.nativeShape(pair: SignatureEntries.MountPair, type: (String) -> Long?) =
    nativeShape(pair.parentPoint, pair.parentType, pair.childPoint, pair.childType, type)
