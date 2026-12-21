package com.detectany.collectors.behaviorcheck

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput

/**
 * C11 observes network settings, accessibility, telephony, battery and clock consistency.
 */
class BehaviorCheckCollector(
    private val context: Context,
) : Collector {

    override val id: CollectorId = CollectorId.C11_BEHAVIORAL

    /** Signature updates can extend the known tool list. */
    private val knownAutomationPackages = setOf(
        "org.autojs.autojs", "org.autojs.autoxjs.v6",
        "com.stardust.autojs", "io.github.autojs",
        "com.arlosoft.macrodroid",
        "net.dinglisch.android.taskerm",
        "com.touchsprite.android", "com.lrappsoft.lanren",
        "com.example.easyclick", "ieasyclick.app",
    )

    /**
     * Check the full component because a service may run inside another package.
     */
    private val automationComponentMarkers = setOf(
        "uiautomator", // UI Automator service host.
        "appium",
    )

    /** Exclude common system services, password managers and assistive tools. */
    private val accessibilityWhitelist = setOf(
        "com.google.android.marvin", // TalkBack
        "com.google.android.accessibility", // Select to Speak / Switch Access / Sound Amplifier
        "com.android.accessibilityservice",
        "com.android.settings", // System settings.
        "com.android.systemui", // Android accessibility menu.
        "com.lastpass.lpandroid", "com.agilebits.onepassword",
        "com.bitwarden", "com.dashlane",
        "com.samsung.android.accessibility",
        "com.miui.accessibility", "com.vivo.accessibility", // Vendor system services.
        "com.oplus.accessibility", "com.huawei.accessibility",
        // Huawei distributed clipboard.
        "com.huawei.distributedpasteboard", "com.huawei.screenreader",
        "com.coloros.accessibility", "com.heytap.accessibility",
        // Xiaomi in-car connectivity.
        "com.miui.carlink",
        // Xiaomi system screenshot service.
        "com.miui.screenshot",
    )

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        findings += checkVpn()
        findings += checkVpnOwner()
        findings += checkProxy()
        findings += checkGlobalProxy()
        findings += checkAccessibility()
        findings += checkInstrumentationPosture()
        findings += checkClockConsistency()
        findings += checkSimStatus()
        findings += checkBatteryIntegrity()
        findings += checkGeoConsistency()
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "vpn" to isVpnActive().toString(),
                "proxyHost" to (System.getProperty("http.proxyHost") ?: "null"),
                "clockDriftMs" to lastClockDriftMs.toString(),
                "simState" to (lastSimStates.joinToString(",")).ifEmpty { "n/a" },
                "battery" to (lastBatterySummary ?: "n/a"),
            ),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    // VPN state is weak evidence.

    private fun isVpnActive(): Boolean = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }.getOrDefault(false)

    private fun checkVpn(): List<Finding> {
        return if (isVpnActive()) {
            listOf(
                Finding(
                    ruleId = "network.vpn_active",
                    collector = id,
                    confidence = Confidence.C, // Enterprise and privacy VPNs are legitimate.
                    category = Finding.Category.NETWORK_MITM,
                    framework = null,
                    detail = "VPN transport active (possibly HTTP Toolkit/Packet Capture/PCAPdroid, possibly corporate VPN)",
                    raw = mapOf("vpn" to "true"),
                ),
            )
        } else emptyList()
    }

    // Proxy settings.

    private fun checkProxy(): List<Finding> {
        val host = System.getProperty("http.proxyHost")
        return if (!host.isNullOrBlank()) {
            listOf(
                Finding(
                    ruleId = "network.proxy_set",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.NETWORK_MITM,
                    framework = null,
                    detail = "HTTP proxy configured: $host (possibly Charles/Burp, possibly corporate proxy)",
                    raw = mapOf("hostHash" to host.hashCode().toString()),
                ),
            )
        } else emptyList()
    }

    // Compare the global HTTP proxy with the process view.

    private fun checkGlobalProxy(): List<Finding> {
        // Expect a host and port, possibly with exclusions. An unset value may be null or none.
        val gp = runCatching {
            Settings.Global.getString(context.contentResolver, Settings.Global.HTTP_PROXY)
        }.getOrNull()?.trim().orEmpty()
        if (gp.isEmpty() || gp == "none" || gp == ":0") return emptyList()
        return listOf(
            Finding(
                ruleId = "network.global_proxy_set",
                collector = id,
                confidence = Confidence.C, // Enterprise policy and parental controls can set a proxy.
                category = Finding.Category.NETWORK_MITM,
                framework = null,
                detail = "System-wide HTTP proxy configured: $gp (device-wide interception surface, MITM tool signature)",
                raw = mapOf("proxyHash" to gp.hashCode().toString()),
            ),
        )
    }

    // Classify enabled accessibility services after excluding known legitimate components.

    private fun checkAccessibility(): List<Finding> = buildList {
        val enabledServices = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
        }.getOrDefault("")

        if (enabledServices.isBlank()) return@buildList

        val services = enabledServices.split(":").filter { it.isNotBlank() }

        for (svc in services) {
            val svcLower = svc.lowercase()
            val pkg = svc.substringBefore("/").lowercase()

            // Skip known accessibility providers.
            if (accessibilityWhitelist.any { pkg.startsWith(it.lowercase()) }) continue

            // Known automation packages or components supply behavioral evidence.
            val isKnownAutomation = AutomationMatching.isKnownAutomation(svc, knownAutomationPackages, automationComponentMarkers)
            add(
                Finding(
                    ruleId = if (isKnownAutomation) "automation.known.$pkg" else "automation.unknown.$pkg",
                    collector = id,
                    confidence = if (isKnownAutomation) Confidence.B else Confidence.C,
                    category = Finding.Category.AUTOMATION,
                    framework = if (isKnownAutomation) pkg.substringAfterLast(".") else null,
                    detail = if (isKnownAutomation) {
                        "Accessibility service enabled for known automation tool $pkg"
                    } else {
                        "Accessibility service outside the allowlist: $pkg (grade C, inconclusive on its own)"
                    },
                    raw = mapOf("pkgHash" to pkg.hashCode().toString(), "known" to isKnownAutomation.toString()),
                ),
            )
        }
    }

    // Thread names, argv0 and the instrumentation instance provide separate observations. Reflection
    // failure alone supplies no evidence.

    private fun checkInstrumentationPosture(): List<Finding> = buildList {
        val argv0 = readSelfArgv0()
        val instrThread = readSelfThreadComms().firstOrNull { AutomationMatching.isInstrumentationThread(it) }
        val argvHit = argv0.startsWith("instr:", true)
        val instrClass = readInstrumentationClass()

        if (instrThread == null && !argvHit && instrClass == null) return@buildList
        add(
            Finding(
                ruleId = "automation.instrumented",
                collector = id,
                confidence = Confidence.B,
                category = Finding.Category.AUTOMATION,
                framework = "instrumentation",
                detail = "Process running under test instrumentation" +
                    (instrThread?.let { " (thread comm: \"$it\")" } ?: "") +
                    (if (argvHit) " (argv0: \"${argv0.take(40)}\")" else "") +
                    (instrClass?.let { " (instrumentation class: $it)" } ?: ""),
                raw = buildMap {
                    instrThread?.let { put("thread", it) }
                    if (argvHit) put("argv0", argv0.take(40))
                    instrClass?.let { put("class", it) }
                },
            ),
        )
    }

    // ProcSelfReads handles native availability.
    private fun readSelfArgv0(): String =
        com.detectany.core.nativeplatform.ProcSelfReads.argv0()

    private fun readSelfThreadComms(): List<String> =
        com.detectany.core.nativeplatform.ProcSelfReads.threadComms()

    private fun readInstrumentationClass(): String? = runCatching {
        val at = Class.forName("android.app.ActivityThread").getMethod("currentActivityThread").invoke(null)
            ?: return@runCatching null
        val field = at.javaClass.getDeclaredField("mInstrumentation")
        field.isAccessible = true
        (field.get(at) as? android.app.Instrumentation)?.javaClass?.name
    }.getOrNull()?.takeIf { it != "android.app.Instrumentation" } // The base class is normal on a cold start.

    // Identify the always-on VPN owner when visible.

    private fun checkVpnOwner(): List<Finding> {
        // The secure setting may expose a package name.
        val owner = runCatching {
            Settings.Secure.getString(context.contentResolver, "always_on_vpn_app")
        }.getOrNull()?.trim().orEmpty()
        if (owner.isEmpty() || owner == context.packageName) return emptyList()
        return listOf(
            Finding(
                ruleId = "network.vpn_owner",
                collector = id,
                confidence = Confidence.C, // Enterprise VPNs are legitimate.
                category = Finding.Category.NETWORK_MITM,
                framework = null,
                detail = "Always-on VPN owner app: $owner (full-traffic tunnel; possibly corporate VPN or a capture/split tool)",
                raw = mapOf("pkgHash" to owner.hashCode().toString()),
            ),
        )
    }

    // Treat SIM observations as weak and select the modem count API by platform version.

    private var lastSimStates: List<String> = emptyList()

    /** Framework SIM state for a fully loaded card. */
    private val SIM_STATE_LOADED_VAL = 10

    private fun checkSimStatus(): List<Finding> = buildList {
        val tm = runCatching { context.getSystemService(android.telephony.TelephonyManager::class.java) }.getOrNull()
            ?: return@buildList
        // Skip devices without telephony.
        val hasTelephony = runCatching {
            context.packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_TELEPHONY)
        }.getOrDefault(false)
        if (!hasTelephony) return@buildList

        val modemCount = runCatching {
            if (android.os.Build.VERSION.SDK_INT >= 30) tm.activeModemCount else @Suppress("DEPRECATION") tm.phoneCount
        }.getOrDefault(0)
        if (modemCount <= 0) return@buildList

        val states = (0 until modemCount).map { slot ->
            // Gate the slot-specific API by Android version.
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                runCatching { tm.getSimState(slot) }.getOrDefault(android.telephony.TelephonyManager.SIM_STATE_UNKNOWN)
            } else {
                android.telephony.TelephonyManager.SIM_STATE_UNKNOWN
            }
        }
        lastSimStates = states.map { simStateName(it) }

        // A loaded SIM should have operator information.
        val loaded = states.any { it == SIM_STATE_LOADED_VAL }
        if (loaded) {
            val simIso = runCatching { tm.simCountryIso }.getOrNull().orEmpty()
            val simOp = runCatching { tm.simOperator }.getOrNull().orEmpty()
            val netIso = runCatching { tm.networkCountryIso }.getOrNull().orEmpty()
            if (simIso.isBlank() && simOp.isBlank() && netIso.isBlank()) {
                add(
                    Finding(
                        ruleId = "sim.loaded_but_blank",
                        collector = id,
                        confidence = Confidence.C,
                        category = Finding.Category.SIM_ANOMALY,
                        framework = null,
                        detail = "SIM state LOADED but operator/country all blank — contradictory (software-faked SIM or virtual modem)",
                        raw = mapOf("modems" to modemCount.toString(), "states" to lastSimStates.joinToString(",")),
                    ),
                )
            } else if (simIso.isNotBlank() && netIso.isNotBlank() && simIso != netIso) {
                // Roaming may explain this discrepancy.
                add(
                    Finding(
                        ruleId = "sim.iso_mismatch",
                        collector = id,
                        confidence = Confidence.C,
                        category = Finding.Category.SIM_ANOMALY,
                        framework = null,
                        detail = "SIM country ($simIso) differs from registered network country ($netIso) (legal while roaming; cross with GPS/timezone to indicate spoofing)",
                        raw = mapOf("simIso" to simIso, "netIso" to netIso),
                    ),
                )
            }
        }

        // Empty slots are common even on devices with multiple modems.
        val allAbsent = states.isNotEmpty() && states.all { it == android.telephony.TelephonyManager.SIM_STATE_ABSENT }
        if (allAbsent) {
            add(
                Finding(
                    ruleId = "sim.all_absent",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.SIM_ANOMALY,
                    framework = null,
                    detail = "Device has cellular capability but all SIM slots ABSENT (common on cloud phones/device farms; backup devices legal — C-grade, not conclusive)",
                    raw = mapOf("modems" to modemCount.toString()),
                ),
            )
        }
    }

    // Compare the time zone region with the SIM and locale.

    private fun checkGeoConsistency(): List<Finding> {
        val tm = runCatching { context.getSystemService(android.telephony.TelephonyManager::class.java) }.getOrNull()
            ?: return emptyList()
        val simIso = runCatching { tm.simCountryIso }.getOrNull()?.uppercase().orEmpty()
        if (simIso.isBlank()) return emptyList()

        val tzId = java.util.TimeZone.getDefault().id
        val tzRegion = runCatching { android.icu.util.TimeZone.getRegion(tzId) }.getOrNull()?.uppercase().orEmpty()
        if (tzRegion.isBlank() || tzRegion == "001") return emptyList() // Region 001 represents zones such as UTC.
        if (tzRegion == simIso) return emptyList() // Agreement provides no signal.

        // Use the locale country as another observation.
        val localeCountry = java.util.Locale.getDefault().country.uppercase()
        return if (localeCountry.isNotEmpty() && localeCountry != simIso) {
            listOf(
                Finding(
                    ruleId = "geo.tz_sim_mismatch",
                    collector = id,
                    confidence = Confidence.C, // Travel and dual SIMs can explain disagreement.
                    category = Finding.Category.SIM_ANOMALY,
                    framework = null,
                    detail = "Geo tripartite inconsistency: timezone region ($tzRegion) and locale ($localeCountry) both differ from SIM country ($simIso) (tz=$tzId) — device/GPS spoofing signature",
                    raw = mapOf("tzRegion" to tzRegion, "simIso" to simIso, "locale" to localeCountry, "tz" to tzId),
                ),
            )
        } else emptyList()
    }

    private fun simStateName(s: Int): String = when (s) {
        android.telephony.TelephonyManager.SIM_STATE_ABSENT -> "ABSENT"
        android.telephony.TelephonyManager.SIM_STATE_PIN_REQUIRED -> "PIN"
        android.telephony.TelephonyManager.SIM_STATE_PUK_REQUIRED -> "PUK"
        android.telephony.TelephonyManager.SIM_STATE_NETWORK_LOCKED -> "NET_LOCK"
        android.telephony.TelephonyManager.SIM_STATE_READY -> "READY"
        android.telephony.TelephonyManager.SIM_STATE_NOT_READY -> "NOT_READY"
        android.telephony.TelephonyManager.SIM_STATE_PERM_DISABLED -> "PERM_DIS"
        android.telephony.TelephonyManager.SIM_STATE_CARD_IO_ERROR -> "IO_ERR"
        android.telephony.TelephonyManager.SIM_STATE_CARD_RESTRICTED -> "RESTRICTED"
        SIM_STATE_LOADED_VAL -> "LOADED"
        else -> "UNKNOWN"
    }

    // Compare framework battery readings with kernel power supplies.

    private var lastBatterySummary: String? = null

    private fun checkBatteryIntegrity(): List<Finding> = buildList {
        val intent = runCatching {
            context.registerReceiver(null, android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED))
        }.getOrNull() ?: return@buildList

        val present = runCatching { intent.getBooleanExtra(android.os.BatteryManager.EXTRA_PRESENT, true) }.getOrDefault(true)
        val level = runCatching { intent.getIntExtra(android.os.BatteryManager.EXTRA_LEVEL, -1) }.getOrDefault(-1)
        val voltage = runCatching { intent.getIntExtra(android.os.BatteryManager.EXTRA_VOLTAGE, -1) }.getOrDefault(-1) // mV
        val temp = runCatching { intent.getIntExtra(android.os.BatteryManager.EXTRA_TEMPERATURE, -1) }.getOrDefault(-1) // 0.1°C
        val status = runCatching { intent.getIntExtra(android.os.BatteryManager.EXTRA_STATUS, -1) }.getOrDefault(-1)
        lastBatterySummary = "present=$present level=$level v=$voltage t=$temp status=$status"

        if (!present) return@buildList

        // A reported charge level without voltage suggests inconsistent data.
        if (level > 5 && voltage == 0) {
            add(
                Finding(
                    ruleId = "battery.level_without_voltage",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.VIRTUAL_ENV,
                    framework = null,
                    detail = "Battery level $level% but voltage 0mV — charge-without-voltage physical contradiction (virtual battery; some kernels legitimately omit voltage)",
                    raw = mapOf("level" to level.toString(), "voltage" to voltage.toString()),
                ),
            )
        }

        // A nonempty battery with zero temperature can indicate a missing sensor.
        if (level > 5 && temp == 0) {
            add(
                Finding(
                    ruleId = "battery.zero_temperature",
                    collector = id,
                    confidence = Confidence.C,
                    category = Finding.Category.VIRTUAL_ENV,
                    framework = null,
                    detail = "Battery temperature 0.0°C (sub-freezing sustained operation physically implausible — virtual-battery default)",
                    raw = mapOf("temp" to "0"),
                ),
            )
        }

        // A framework battery with no kernel supply is a cross-layer discrepancy.
        val psDir = java.io.File("/sys/class/power_supply")
        if (psDir.isDirectory) {
            val supplies = runCatching { psDir.list()?.toList() }.getOrNull()
            if (supplies != null && supplies.isEmpty()) {
                add(
                    Finding(
                        ruleId = "battery.framework_only",
                        collector = id,
                        confidence = Confidence.C,
                        category = Finding.Category.VIRTUAL_ENV,
                        framework = null,
                        detail = "Framework reports battery (level=$level%) but /sys/class/power_supply empty — no kernel power supplies (cloud-phone/container cross-layer contradiction)",
                        raw = mapOf("level" to level.toString(), "powerSupplies" to "0"),
                    ),
                )
            }
        }
        // Unreadable directories provide no evidence.
    }
    // Compare elapsed clocks over a 500 ms interval.

    private var lastClockDriftMs: Long = 0

    private fun checkClockConsistency(): List<Finding> {
        val windowMs = 500L // Other collectors run concurrently.
        val boottimeStart = android.os.SystemClock.elapsedRealtimeNanos()
        val monotonicStart = System.nanoTime()

        // Keep the CPU active during the measurement.
        while (System.nanoTime() - monotonicStart < windowMs * 1_000_000) {
            // busy-wait
        }

        val boottimeElapsed = android.os.SystemClock.elapsedRealtimeNanos() - boottimeStart
        val monotonicElapsed = System.nanoTime() - monotonicStart
        val driftNs = boottimeElapsed - monotonicElapsed
        lastClockDriftMs = driftNs / 1_000_000

        // Allow a wide margin above typical clock drift.
        return if (kotlin.math.abs(lastClockDriftMs) > 100) {
            listOf(
                Finding(
                    ruleId = "speedhack.clock_drift",
                    collector = id,
                    confidence = Confidence.B,
                    category = Finding.Category.SPEED_HACK,
                    framework = null,
                    detail = "Clock-source inconsistency: BOOTTIME drift ${lastClockDriftMs}ms (>100ms threshold) — speed-hack signature",
                    raw = mapOf(
                        "boottimeMs" to (boottimeElapsed / 1_000_000).toString(),
                        "monotonicMs" to (monotonicElapsed / 1_000_000).toString(),
                        "driftMs" to lastClockDriftMs.toString(),
                    ),
                ),
            )
        } else emptyList()
    }

}
