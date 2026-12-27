package com.detectany.collectors.behaviorcheck

import android.content.Context
import com.detectany.core.nativeplatform.views.DeviceViews
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ObservedRound
import com.detectany.core.model.ScanInput

/**
 * C11 observes network settings, accessibility, telephony and battery.
 */
class BehaviorCheckCollector(
    private val context: Context,
    private val accessibilityPolicy: AccessibilityPolicy = AccessibilityPolicy(),
) : Collector {

    override val id: CollectorId = CollectorId.C11_BEHAVIORAL

    override fun collect(input: ScanInput): CollectorResult = collectRound(input, null)

    fun observeOnce() = ObservedRound(this) { input ->
        val facts = PostureObservation()
        val result = collectRound(input, facts)
        result to facts.takeUnless { result.status == CollectorResult.Status.BLOCKED }
    }

    private fun collectRound(input: ScanInput, facts: PostureObservation?): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        val network = networkEvidence(context)
        facts?.apply {
            vpn = network.vpnActive
            alwaysOn = network.alwaysOn
            sources = network.sources.map { it.name }.toSet()
            incomplete = network.incomplete
        }
        findings += network.findings()
        val accessibility = AccessibilityEvidence.read(context, accessibilityPolicy, facts)
        facts?.settingsUnavailable = accessibility.settingsUnavailable
        findings += accessibility.findings
        findings += checkInstrumentationPosture(facts)
        val summary = PostureSummary()
        findings += checkSimStatus(facts, summary)
        findings += checkBatteryIntegrity(facts, summary)
        findings += checkGeoConsistency(facts)
        CollectorResult(
            collector = id,
            status = if (network.incomplete || accessibility.settingsUnavailable) CollectorResult.Status.DEGRADED else CollectorResult.Status.OK,
            findings = findings,
            meta = mapOf(
                "accessibilitySettings" to if (accessibility.settingsUnavailable) "unavailable" else "read",
                "vpn" to (network.vpnActive?.toString() ?: "unknown"),
                "proxySources" to network.sources.joinToString(",") { it.name },
                "simState" to summary.sim,
                "battery" to summary.battery,
            ),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    // Thread names, argv0 and the instrumentation instance provide separate observations. Reflection
    // failure alone supplies no evidence.

    private fun checkInstrumentationPosture(facts: PostureObservation?): List<Finding> = buildList {
        val argv0 = readSelfArgv0()
        val instrThread = readSelfThreadComms().firstOrNull { AutomationMatching.isInstrumentationThread(it) }
        val argvHit = argv0.startsWith("instr:", true)
        val instrClass = DeviceViews.readInstrumentationClass()

        facts?.instrumentationThread = instrThread != null
        facts?.argv = argvHit
        facts?.customClass = instrClass != null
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

    // Treat SIM observations as weak and select the modem count API by platform version.

    internal class PostureSummary {
        var sim = "n/a"
        var battery = "n/a"
    }

    /** Framework SIM state for a fully loaded card. */
    private val SIM_STATE_LOADED_VAL = DeviceViews.LOADED

    private fun checkSimStatus(facts: PostureObservation?, summary: PostureSummary): List<Finding> = buildList {
        val sim = DeviceViews.sim(context)
        facts?.telephony = sim.available
        val states = sim.states
        val modemCount = states.size
        if (modemCount == 0) return@buildList
        facts?.modems = modemCount
        facts?.loaded = sim.loaded
        facts?.absent = sim.absent
        summary.sim = states.joinToString(",") { simStateName(it) }

        if (sim.loaded > 0) {
            val simIso = sim.simIso
            val netIso = sim.networkIso
            facts?.simBlank = simIso.isBlank()
            facts?.operatorBlank = sim.operatorBlank
            facts?.networkBlank = netIso.isBlank()
            facts?.countriesDiffer = sim.differ
            if (simIso.isBlank() && sim.operatorBlank && netIso.isBlank()) {
                add(
                    Finding(
                        ruleId = "sim.loaded_but_blank",
                        collector = id,
                        confidence = Confidence.C,
                        category = Finding.Category.SIM_ANOMALY,
                        framework = null,
                        detail = "SIM state LOADED but operator/country all blank — contradictory (software-faked SIM or virtual modem)",
                        raw = mapOf("modems" to modemCount.toString(), "states" to summary.sim),
                    ),
                )
            } else if (sim.differ) {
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

    private fun checkGeoConsistency(facts: PostureObservation?): List<Finding> {
        val region = DeviceViews.region(context) ?: return emptyList()
        facts?.zoneDiffers = region.differs
        facts?.localeDiffers = region.localeDiffers
        val simIso = region.sim
        val tzRegion = region.zone
        val tzId = region.id
        val localeCountry = region.locale
        return if (region.localeDiffers == true) {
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

    private fun checkBatteryIntegrity(facts: PostureObservation?, summary: PostureSummary): List<Finding> = buildList {
        val battery = DeviceViews.battery(context) ?: return@buildList
        val present = battery.present
        val level = battery.level
        val voltage = battery.voltage
        val temp = battery.temp
        val status = battery.status
        summary.battery = "present=$present level=$level v=$voltage t=$temp status=$status"

        facts?.present = present
        if (!present) return@buildList
        facts?.level = level.takeIf { it >= 0 }
        facts?.zeroVoltage = voltage == 0
        facts?.zeroTemperature = temp == 0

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
        facts?.emptySupply = battery.emptySupply
        if (battery.emptySupply == true) {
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
}
