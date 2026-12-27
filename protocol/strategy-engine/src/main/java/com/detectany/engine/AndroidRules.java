package com.detectany.engine;

import java.util.Arrays;
import java.util.List;

/** Ordered Android rule snapshot v4. The offline parity test checks the source table. */
final class AndroidRules {
    private AndroidRules() {}

    static final List<Scoring.Rule> V4 = Arrays.asList(
        new Scoring.Rule("rule.magisk", "magisk", 12, true,
            "app.magisk", "mount.source_magisk", "mount.debug_ramdisk", "path.debug_ramdisk", "sock.fs.magisk_socket", "prop.init_svc_magisk", "prop.magisk_version", "mount.stdev_deviation", "behavior.selinux_label.magisk"),
        new Scoring.Rule("rule.ksu", "ksu", 14, true,
            "behavior.ksu_supercall", "app.ksu", "path.ksu", "sock.ksud", "behavior.legacy_prctl", "behavior.selinux_label.ksu_file"),
        new Scoring.Rule("rule.ksunext", "ksunext", 12, true,
            "app.ksunext"),
        new Scoring.Rule("rule.sukisu", "sukisu", 12, true,
            "app.sukisu"),
        new Scoring.Rule("rule.apatch", "apatch", 14, true,
            "behavior.apatch_supercall", "app.apatch", "path.apatch"),
        new Scoring.Rule("rule.lsposed", "lsposed", 12, true,
            "sock.lsposed", "mem.known_path", "behavior.selinux_label.lsposed", "path.riru", "prop.riru_bridge", "path.lsposed", "app.lsposed_manager"),
        new Scoring.Rule("rule.zygisknext", "zygisknext", 12, true,
            "behavior.nativebridge_sticky", "path.zygisk", "sock.zygiskd", "sock.fs.zygisk", "path.rezygisk", "mem.injected_memfd", "prop.zygisk_denylists"),
        new Scoring.Rule("rule.rezygisk", "rezygisk", 12, true,
            "path.rezygisk"),
        new Scoring.Rule("rule.hook", "HOOK", 15, false,
            "triple.svc_libc", "triple.java_native", "behavior.triple_diff", "integrity.prologue", "integrity.got_", "mem.maps_tampered", "mem.hidden_mapping", "mem.fd_data_adb"),
        new Scoring.Rule("rule.anti_detect", "ANTI_DETECT_PRESENT", 16, false,
            "mount.too_clean", "prop.area_anomaly", "mount.fstype_cross", "path.shamiko", "app.hma", "path.hma."),
        new Scoring.Rule("rule.su_binary", "ROOT_USERSPACE", 8, false,
            "path.su."),
        new Scoring.Rule("rule.repackaged", "REPACKAGED", 18, false,
            "selfguard.repackaged_signature", "selfguard.dex_crc", "mem.known_path", "app.lspatch"),
        new Scoring.Rule("rule.attestation_info", "ATTESTATION_SPOOF", 6, false,
            "attest.degraded", "attest.rejected"),
        new Scoring.Rule("rule.attestation_integrity", "ATTESTATION_SPOOF", 18, false,
            "attest.keybox_revoked", "attest.cross.", "attest.software_backed", "attest.software_root_hardware_claim"),
        new Scoring.Rule("rule.trickystore", "trickystore", 18, true,
            "path.trickystore."),
        new Scoring.Rule("rule.susfs", "susfs", 16, true,
            "mount.fstype_cross", "fs.susfs"),
        new Scoring.Rule("rule.trustmealready", "trustmealready", 12, true,
            "app.trustmealready"),
        new Scoring.Rule("rule.zygiskdetect", "zygiskdetect", 10, true,
            "app.zygiskdetect"),
        new Scoring.Rule("rule.vector", "vector", 12, true,
            "app.vector"),
        new Scoring.Rule("rule.neozygisk", "neozygisk", 12, true,
            "app.neozygisk"),
        new Scoring.Rule("rule.nyazygisk", "nyazygisk", 12, true,
            "app.nyazygisk"),
        new Scoring.Rule("rule.frida", "INSTRUMENTATION", 16, false,
            "frida.", "path.frida."),
        new Scoring.Rule("rule.emulator", "EMULATOR", 14, false,
            "emulator.", "battery."),
        new Scoring.Rule("rule.virtual_env", "VIRTUAL_ENV", 14, false,
            "virtual."),
        new Scoring.Rule("rule.network_mitm", "NETWORK_MITM", 8, false,
            "network.vpn", "network.proxy", "network.global_proxy"),
        new Scoring.Rule("rule.sim_anomaly", "SIM_ANOMALY", 8, false,
            "sim.", "geo."),
        new Scoring.Rule("rule.automation", "AUTOMATION", 12, false,
            "automation.", "input.", "app.appium", "app.test_orchestrator"),
        new Scoring.Rule("rule.screenshare", "SCREEN_SHARE", 14, false,
            "screenshare.", "app.screenrecorder"),
        new Scoring.Rule("rule.fakegps", "GPS_SPOOF", 10, false,
            "app.fakegps"),
        new Scoring.Rule("rule.fakecamera", "CAMERA_SPOOF", 12, false,
            "app.fakecamera"),
        new Scoring.Rule("rule.deviceidchanger", "DEVICE_SPOOF", 10, false,
            "app.deviceidchanger", "app.virtualnet"),
        new Scoring.Rule("rule.pif", "pif", 12, true,
            "prop.build_pair.", "path.pif")
    );

    static int code(String id, String category) {
        if (id.equals("prop.verified_boot_lie")) return 103;
        if (id.equals("prop.zygisk_denylists")) return 202;
        if (id.equals("prop.test_keys") || id.equals("prop.debuggable")) return 107;
        if (id.equals("mount.system_ca_tmpfs") || id.startsWith("system_ca.")) return 603;
        if (id.startsWith("mount.overlay.") || id.startsWith("mount.art_compiler.") ||
                    id.equals("mount.art_data_override") || id.equals("mount.overlay_view")) return 104;
        if (id.equals("selfguard.debugger_attached") || id.equals("selfguard.tracer_pid")) return 204;
        if (id.equals("mem.maps_tampered") || id.equals("mem.hidden_mapping")) return 206;
        if (id.equals("virtual.clone_user")) return 303;
        if (id.startsWith("emulator.sensor")) return 304;
        if (id.startsWith("battery.")) return 305;
        if (id.startsWith("automation.known.") || id.startsWith("automation.unknown.")) return 401;
        if (id.equals("input.accessibility_ratio")) return 403;
        if (id.equals("input.synthetic_ratio") || id.equals("screenshare.virtual_input")) return 404;
        if (id.equals("automation.instrumented")) return 405;
        if (id.equals("screenshare.recording_active")) return 502;
        if (id.equals("screenshare.virtual_display_shell_control")) return 503;
        if (id.startsWith("screenshare.virtual_display_")) return 504;
        if (id.startsWith("network.vpn")) return 601;
        if (id.equals("network.proxy_set") || id.equals("network.global_proxy_set")) return 602;
        if (id.equals("geo.tz_sim_mismatch")) return 704;
        if (id.equals("sim.iso_mismatch")) return 803;
        switch (category) {
            case "ROOT_KERNEL": return 101;
            case "ROOT_USERSPACE": return 102;
            case "ANTI_DETECT_PRESENT": return 105;
            case "ATTESTATION_SPOOF": return 106;
            case "HOOK": return 201;
            case "ZYGISK": return 202;
            case "INSTRUMENTATION": return 203;
            case "REPACKAGED": return 205;
            case "EMULATOR": return 301;
            case "VIRTUAL_ENV": return 302;
            case "AUTOMATION": return 402;
            case "SCREEN_SHARE": return 501;
            case "REMOTE_CONTROL": return 503;
            case "OVERLAY_INJECTION": return 505;
            case "NETWORK_MITM": return 604;
            case "DEVICE_SPOOF": return 701;
            case "GPS_SPOOF": return 702;
            case "CAMERA_SPOOF": return 703;
            case "SIM_ANOMALY": return 801;
            case "SPEED_HACK": return 999;
            default: throw new IllegalArgumentException("Unregistered category");
        }
    }
}
