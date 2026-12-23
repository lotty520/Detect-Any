package com.detectany.identity

import java.util.Collections

enum class ModuleFamily { ENGINE, BRIDGE, SUPPORT, OTHER, UNKNOWN }

class ModuleRules(val version: Int, names: Map<String, ModuleFamily>) {
    val names: Map<String, ModuleFamily> = Collections.unmodifiableMap(names.toMap())
}
