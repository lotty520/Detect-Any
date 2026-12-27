package com.detectany.engine;

import java.util.Arrays;
import java.util.Collections;
import org.junit.Test;
import static com.detectany.engine.PlatformFacts.*;
import static com.detectany.engine.PlatformStrategy.*;
import static org.junit.Assert.*;

public class PlatformStrategyTest {
    private static void ordered(Result r, String... expected) {
        assertEquals(expected.length, r.matches.size());
        for (int i = 0; i < expected.length; i++) {
            Match m = r.matches.get(i);
            assertEquals(expected[i], m.id + "/" + m.grade);
        }
    }

    private static Virtual sensors(boolean available, boolean rhythm) {
        return new Virtual(0, false, false, false, 0, false, false,
            available, false, rhythm, false, available, rhythm ? 16 : 0, rhythm ? 100 : 0, rhythm,
            Profile.UNKNOWN, Basis.UNKNOWN, 0, Reading.UNKNOWN, Reading.UNKNOWN, Reading.UNKNOWN, false, 0);
    }

    @Test public void rhythmIsDistinctFromAbsenceAndMissingAccess() {
        ordered(virtual(sensors(false, false)));
        ordered(virtual(sensors(true, false)), "emulator.sensors_absent/C");
        ordered(virtual(sensors(true, true)), "emulator.sensor_constant/B");
        ordered(virtual(new Virtual(257, true, true, true, 3, true, true,
            false, false, false, false, false, 0, 0, false, Profile.CLONE, Basis.USER_TYPE, 3,
            Reading.YES, Reading.YES, Reading.YES, true, 33)),
            "emulator.build.generic/B", "emulator.build.ranchu/B", "emulator.qemu/A",
            "emulator.cuttlefish/C", "emulator.avd_name/B", "emulator.hw.qemu/A", "emulator.hw.qemu/A",
            "emulator.cpu_mismatch/A", "virtual.clone_user/C", "virtual.uid_mismatch/C",
            "virtual.container.path/B", "emulator.gl.emulator_translator/B", "emulator.gl.swiftshader/C");
    }

    @Test public void independentSourcesSurviveDegradedAccess() {
        Result r = posture(new Posture(Reading.YES, Reading.YES, 65, true, false, Arrays.asList(62, 1),
            false, true, true, Reading.YES, 2, 0, 2, false, false, false, false,
            Reading.YES, Reading.YES, Reading.YES, 7, true, true, Reading.YES));
        assertEquals(Status.DEGRADED, r.status);
        ordered(r, "network.vpn_active/C", "network.proxy_set/C", "automation.unknown/C", "automation.known/B",
            "automation.instrumented/B", "sim.all_absent/C", "battery.level_without_voltage/C",
            "battery.zero_temperature/C", "battery.framework_only/C", "geo.tz_sim_mismatch/C");
        assertEquals(2, r.matches.get(3).slot);
        ordered(posture(new Posture(Reading.UNKNOWN, Reading.YES, 64, false, true, Collections.emptyList(),
            false, false, false, Reading.YES, 1, 1, 0, true, true, true, false,
            Reading.YES, Reading.UNKNOWN, Reading.YES, 6, true, true, Reading.UNKNOWN)),
            "network.vpn_owner/C", "network.global_proxy_set/C", "sim.loaded_but_blank/C");
    }

    private static Screen touch(int count, int accessibility, int synthetic) {
        return new Screen(Recording.UNKNOWN, Access.UNKNOWN, Route.UNKNOWN, Location.UNKNOWN,
            Association.UNKNOWN, false, Input.UNKNOWN, Pointer.UNKNOWN, Access.UNAVAILABLE, 0,
            Apps.NOT_CONFIGURED, Collections.emptyList(), false, count, 0, 0, accessibility, 0, synthetic,
            false, Reading.YES, Reading.YES, Reading.YES, Reading.YES, Reading.YES, History.ACTIVE, 1, 2, 3);
    }

    @Test public void historyAndDebugCannotRescueMissingDirectCoverage() {
        assertEquals(Status.BLOCKED, screen(touch(0, 0, 0)).status);
        ordered(screen(touch(29, 29, 29)));
        ordered(screen(touch(30, 9, 15)));
        ordered(screen(touch(30, 10, 16)), "input.accessibility_ratio/C", "input.synthetic_ratio/C");
        Result r = screen(new Screen(Recording.VISIBLE, Access.COMPLETE, Route.DEFAULT, Location.SECONDARY,
            Association.NONE, true, Input.PRESENT, Pointer.CANDIDATE, Access.COMPLETE, 2,
            Apps.CONFIGURED, Arrays.asList(Service.UNKNOWN, Service.ENABLED), false, 1, 1, 0, 0, 0, 0,
            true, Reading.UNKNOWN, Reading.UNKNOWN, Reading.UNKNOWN, Reading.UNKNOWN, Reading.UNKNOWN,
            History.UNAVAILABLE, 0, 0, 0));
        ordered(r, "screenshare.recording_active/C", "overlay.touch_obscured/C",
            "screenshare.virtual_display_posture/C", "screenshare.scrcpy_socket/C",
            "screenshare.remote_desktop/C", "screenshare.remote_desktop/B");
        assertEquals(2, r.matches.get(5).slot);
    }

    @Test public void guardDoesNotInferFromMissingBaseline() {
        Result r = guard(new Guard(Baseline.UNAVAILABLE, Baseline.NOT_CONFIGURED, Reading.UNKNOWN));
        assertEquals(Status.DEGRADED, r.status);
        ordered(r);
        ordered(guard(new Guard(Baseline.DIFFERENT, Baseline.DIFFERENT, Reading.YES)),
            "selfguard.repackaged_signature/A", "selfguard.dex_crc/B", "selfguard.tracer_pid/B");
    }

    @Test public void guardCoverageRequiresTwoComparisonsAndAReadableTrace() {
        for (Baseline missing : Arrays.asList(Baseline.NOT_CONFIGURED, Baseline.UNAVAILABLE)) {
            Result noSignature = guard(new Guard(missing, Baseline.EQUAL, Reading.NO));
            assertEquals(Status.DEGRADED, noSignature.status);
            ordered(noSignature);
            Result noDex = guard(new Guard(Baseline.DIFFERENT, missing, Reading.YES));
            assertEquals(Status.DEGRADED, noDex.status);
            ordered(noDex, "selfguard.repackaged_signature/A", "selfguard.tracer_pid/B");
        }
        assertEquals(Status.DEGRADED, guard(new Guard(Baseline.EQUAL, Baseline.EQUAL, Reading.UNKNOWN)).status);
        assertEquals(Status.OK, guard(new Guard(Baseline.EQUAL, Baseline.EQUAL, Reading.NO)).status);
        assertEquals(Status.OK, guard(new Guard(Baseline.DIFFERENT, Baseline.DIFFERENT, Reading.YES)).status);
    }

    @Test public void syntheticCoverageCannotSubstituteForAnExplicitContradiction() {
        Result expired = syntheticProof(new SyntheticProof(Chain.HARDWARE, Revocation.UNAVAILABLE,
            Freshness.EXPIRED, Scope.CROSS_CHECK, false, 0));
        ordered(expired);
        assertEquals(Status.DEGRADED, expired.status);
        ordered(syntheticProof(new SyntheticProof(Chain.HARDWARE, Revocation.SNAPSHOT,
            Freshness.CURRENT, Scope.CROSS_CHECK, false, 15)), "attest.cross.verified_boot_state/A",
            "attest.cross.bootloader_lock_mismatch/A", "attest.cross.patch_level_future/A",
            "attest.cross.strongbox_capability_mismatch/A");
        ordered(syntheticProof(new SyntheticProof(Chain.REJECTED, Revocation.LIVE,
            Freshness.CURRENT, Scope.CHAIN, true, 0)), "attest.software_root_hardware_claim/C");
    }
}
