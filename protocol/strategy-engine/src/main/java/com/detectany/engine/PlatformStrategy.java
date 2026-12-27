package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static com.detectany.engine.PlatformFacts.*;

/** Ordered offline matches. Dynamic suffixes use one-based, frame-local positions. */
public final class PlatformStrategy {
    private PlatformStrategy() {}

    public enum Status { OK, DEGRADED, BLOCKED }

    public static final class Match {
        public final String id, grade, category, framework;
        public final int slot;

        private Match(String id, String grade, String category, String framework, int slot) {
            this.id = id;
            this.grade = grade;
            this.category = category;
            this.framework = framework;
            this.slot = slot;
        }
    }

    public static class Result {
        public final Status status;
        public final List<Match> matches;

        private Result(Status status, List<Match> rows) {
            this.status = status;
            this.matches = Collections.unmodifiableList(rows);
        }
    }

    private static Match fixed(String id, String grade, String category) {
        return new Match(id, grade, category, null, 0);
    }

    private static final String[] BUILD = {
        "generic", "google_sdk", "sdk_gphone", "vbox86", "nox", "ttVM", "ldplayer", "goldfish", "ranchu"
    };
    private static final String[] HARDWARE = {"qemu", "qemu", "qemu", "vbox", "vbox", "bluestacks", "bluestacks"};
    private static final String[] GL = {
        "emulator_translator", "bluestacks", "tencent_gameloop", "vbox", "avd", "swiftshader"
    };

    private static Match emulator(String suffix, String grade, String framework) {
        return new Match("emulator." + suffix, grade, "EMULATOR", framework, 0);
    }

    private static boolean bit(int mask, int i) {
        return (mask & (1 << i)) != 0;
    }

    public static Result virtual(Virtual v) {
        List<Match> rows = new ArrayList<>();
        for (int i = 0; i < BUILD.length; i++) {
            if (bit(v.builds, i)) rows.add(emulator("build." + BUILD[i], "B", BUILD[i]));
        }
        if (v.qemu) rows.add(emulator("qemu", "A", "qemu"));
        if (v.cuttlefish) rows.add(emulator("cuttlefish", "C", "cuttlefish"));
        if (v.avd) rows.add(emulator("avd_name", "B", "avd"));
        for (int i = 0; i < HARDWARE.length; i++) {
            if (bit(v.hardware, i)) rows.add(emulator("hw." + HARDWARE[i], "A", HARDWARE[i]));
        }
        if (v.arm && v.x86) rows.add(emulator("cpu_mismatch", "A", null));
        if (v.sensors) {
            if (v.goldfish) rows.add(emulator("sensor_goldfish", "B", "goldfish"));
            if (!v.accel && !v.gyro) rows.add(emulator("sensors_absent", "C", null));
            else if (v.samples >= 16 && v.spanMs >= 100 && v.constant) {
                rows.add(emulator("sensor_constant", "B", null));
            }
            if (!v.telephony) rows.add(emulator("no_telephony", "C", null));
        }
        if (v.profile == Profile.CLONE && v.basis == Basis.USER_TYPE) {
            rows.add(new Match("virtual.clone_user", "C", "VIRTUAL_ENV", "clone_user", 0));
        }
        if (v.missing == Reading.YES || v.mismatch == Reading.YES) {
            rows.add(fixed("virtual.uid_mismatch", "C", "VIRTUAL_ENV"));
        }
        if (v.path == Reading.YES) rows.add(fixed("virtual.container.path", "B", "VIRTUAL_ENV"));
        for (int i = 0; i < GL.length; i++) {
            if (bit(v.gl, i)) rows.add(emulator("gl." + GL[i], i == 5 ? "C" : "B", GL[i]));
        }
        return new Result(Status.OK, rows);
    }

    public static Result posture(Posture v) {
        List<Match> rows = new ArrayList<>();
        if (v.vpn == Reading.YES) rows.add(fixed("network.vpn_active", "C", "NETWORK_MITM"));
        else if (v.alwaysOn == Reading.YES) rows.add(fixed("network.vpn_owner", "C", "NETWORK_MITM"));
        if (v.proxies != 0) {
            rows.add(fixed(v.proxies == 64 ? "network.global_proxy_set" : "network.proxy_set", "C", "NETWORK_MITM"));
        }
        for (int i = 0; i < v.services.size(); i++) {
            boolean known = bit(v.services.get(i), 0);
            rows.add(new Match(known ? "automation.known" : "automation.unknown", known ? "B" : "C",
                "AUTOMATION", null, i + 1));
        }
        if (v.instrumentationThread || v.argv || v.customClass) {
            rows.add(new Match("automation.instrumented", "B", "AUTOMATION", "instrumentation", 0));
        }
        if (v.loaded > 0) {
            if (v.simBlank && v.networkBlank && v.operatorBlank) {
                rows.add(fixed("sim.loaded_but_blank", "C", "SIM_ANOMALY"));
            } else if (v.countriesDiffer) rows.add(fixed("sim.iso_mismatch", "C", "SIM_ANOMALY"));
        }
        if (v.modems > 0 && v.absent == v.modems) rows.add(fixed("sim.all_absent", "C", "SIM_ANOMALY"));
        if (v.present == Reading.YES) {
            if (v.levelPlusOne - 1 > 5) {
                if (v.zeroVoltage) rows.add(fixed("battery.level_without_voltage", "C", "VIRTUAL_ENV"));
                if (v.zeroTemperature) rows.add(fixed("battery.zero_temperature", "C", "VIRTUAL_ENV"));
            }
            if (v.emptySupply == Reading.YES) rows.add(fixed("battery.framework_only", "C", "VIRTUAL_ENV"));
        }
        if (v.zoneDiffers == Reading.YES && v.localeDiffers == Reading.YES) {
            rows.add(fixed("geo.tz_sim_mismatch", "C", "SIM_ANOMALY"));
        }
        return new Result(v.incomplete || v.settingsUnavailable ? Status.DEGRADED : Status.OK, rows);
    }

    public static Result screen(Screen v) {
        List<Match> rows = new ArrayList<>();
        if (v.recording == Recording.VISIBLE) rows.add(fixed("screenshare.recording_active", "C", "SCREEN_SHARE"));
        if (v.direct + v.partial > 0) rows.add(fixed("overlay.touch_obscured", "C", "OVERLAY_INJECTION"));
        if (v.total >= 30) {
            if (v.accessibility * 10 > v.total * 3) rows.add(fixed("input.accessibility_ratio", "C", "AUTOMATION"));
            if (Math.max(v.synthetic, v.virtual) * 2 > v.total) {
                rows.add(fixed("input.synthetic_ratio", "C", "AUTOMATION"));
            }
        }
        if (v.location == Location.SECONDARY && v.selfTool &&
            (v.association == Association.NONE || v.association == Association.OTHER)) {
            rows.add(new Match("screenshare.virtual_display_posture", "C", "SCREEN_SHARE", "scrcpy", 0));
        }
        if (v.endpoint == Access.COMPLETE && v.endpoints > 0) {
            rows.add(new Match("screenshare.scrcpy_socket", "C", "SCREEN_SHARE", "scrcpy", 0));
        }
        for (int i = 0; i < v.services.size(); i++) {
            rows.add(new Match("screenshare.remote_desktop", v.services.get(i) == Service.ENABLED ? "B" : "C",
                "REMOTE_CONTROL", null, i + 1));
        }
        boolean unavailable = v.recording == Recording.UNAVAILABLE || v.display == Access.UNAVAILABLE ||
            v.route == Route.UNAVAILABLE || v.input == Input.UNAVAILABLE || v.endpoint == Access.UNAVAILABLE ||
            v.apps == Apps.UNAVAILABLE || v.touchUnavailable || v.debugUnavailable;
        boolean direct = v.recording == Recording.VISIBLE || v.recording == Recording.NOT_VISIBLE ||
            v.display == Access.COMPLETE || v.endpoint == Access.COMPLETE ||
            v.route == Route.DEFAULT || v.route == Route.AVAILABLE || v.route == Route.SELECTED ||
            v.route == Route.REMOTE || v.input == Input.PRESENT || v.input == Input.NONE;
        return new Result(rows.isEmpty() && unavailable && !direct ? Status.BLOCKED : Status.OK, rows);
    }

    public static Result guard(Guard v) {
        List<Match> rows = new ArrayList<>();
        if (v.signature == Baseline.DIFFERENT) rows.add(fixed("selfguard.repackaged_signature", "A", "REPACKAGED"));
        if (v.dex == Baseline.DIFFERENT) rows.add(fixed("selfguard.dex_crc", "B", "REPACKAGED"));
        if (v.traced == Reading.YES) rows.add(fixed("selfguard.tracer_pid", "B", "HOOK"));
        boolean observed = compared(v.signature) && compared(v.dex) && v.traced != Reading.UNKNOWN;
        return new Result(observed ? Status.OK : Status.DEGRADED, rows);
    }

    private static boolean compared(Baseline value) {
        return value == Baseline.EQUAL || value == Baseline.DIFFERENT;
    }

    private static final String[] CROSS = {
        "verified_boot_state", "bootloader_lock_mismatch", "patch_level_future", "strongbox_capability_mismatch"
    };

    private static Match proof(String suffix, String grade) {
        return fixed("attest." + suffix, grade, "ATTESTATION_SPOOF");
    }

    public static final class ProofResult extends Result {
        public final Chain reason;
        private ProofResult(Status status, List<Match> rows, Chain reason) {
            super(status, rows);
            this.reason = reason;
        }
    }

    /** Synthetic verifier fixtures only. No input here establishes hardware trust. */
    public static ProofResult syntheticProof(SyntheticProof v) {
        List<Match> rows = new ArrayList<>();
        Status status = Status.DEGRADED;
        switch (v.chain) {
            case ERROR:
            case EMPTY:
            case UNSUPPORTED:
            case TIMEOUT:
            case UNAVAILABLE:
            case OLD_DEVICE:
                break;
            case REJECTED:
                if (v.hardwareClaim) rows.add(proof("software_root_hardware_claim", "C"));
                break;
            case SOFTWARE: rows.add(proof("software_backed", "B")); break;
            case REVOKED:
                rows.add(proof("keybox_revoked", "A"));
                status = Status.OK;
                break;
            case HARDWARE:
                if (v.freshness == Freshness.CURRENT) status = Status.OK;
                for (int i = 0; i < CROSS.length; i++) {
                    if (bit(v.crossDifferences, i)) rows.add(proof("cross." + CROSS[i], "A"));
                }
                break;
            default: throw new AssertionError(v.chain);
        }
        return new ProofResult(status, rows, v.chain);
    }
}
