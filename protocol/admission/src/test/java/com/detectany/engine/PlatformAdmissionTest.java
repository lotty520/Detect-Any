package com.detectany.engine;

import com.detectany.protocol.Contract.Rejection;
import com.detectany.protocol.platformtrial.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class PlatformAdmissionTest {
    private static VirtualSample.Builder virtual() {
        return VirtualSample.newBuilder().setVersion(1)
            .setBuilds(0)
            .setQemu(false)
            .setCuttlefish(false)
            .setAvd(false)
            .setHardware(0)
            .setArm(false)
            .setX86(false)
            .setSensors(false)
            .setGoldfish(false)
            .setAccel(false)
            .setGyro(false)
            .setTelephony(false)
            .setSamples(0)
            .setSpanMs(0)
            .setConstant(false)
            .setProfile(Profile.PROFILE_UNKNOWN)
            .setBasis(Basis.BASIS_UNKNOWN)
            .setVisiblePlusOne(0)
            .setMissing(Reading.READING_UNKNOWN)
            .setMismatch(Reading.READING_UNKNOWN)
            .setPath(Reading.READING_UNKNOWN)
            .setRenderer(false)
            .setGl(0);
    }

    private static PostureSample.Builder posture() {
        return PostureSample.newBuilder().setVersion(1)
            .setVpn(Reading.READING_UNKNOWN)
            .setAlwaysOn(Reading.READING_UNKNOWN)
            .setProxies(0)
            .setIncomplete(false)
            .setSettingsUnavailable(false)
            .setInstrumentationThread(false)
            .setArgv(false)
            .setCustomClass(false)
            .setTelephony(Reading.READING_UNKNOWN)
            .setModems(0)
            .setLoaded(0)
            .setAbsent(0)
            .setSimBlank(false)
            .setNetworkBlank(false)
            .setOperatorBlank(false)
            .setCountriesDiffer(false)
            .setZoneDiffers(Reading.READING_UNKNOWN)
            .setLocaleDiffers(Reading.READING_UNKNOWN)
            .setPresent(Reading.READING_UNKNOWN)
            .setLevelPlusOne(0)
            .setZeroVoltage(false)
            .setZeroTemperature(false)
            .setEmptySupply(Reading.READING_UNKNOWN);
    }

    private static ScreenSample.Builder screen() {
        return ScreenSample.newBuilder().setVersion(1)
            .setRecording(Recording.RECORDING_UNKNOWN)
            .setDisplay(Access.ACCESS_UNKNOWN)
            .setRoute(Route.ROUTE_UNKNOWN)
            .setLocation(Location.LOCATION_UNKNOWN)
            .setAssociation(Association.ASSOCIATION_UNKNOWN)
            .setSelfTool(false)
            .setInput(Input.INPUT_UNKNOWN)
            .setPointer(Pointer.POINTER_UNKNOWN)
            .setEndpoint(Access.ACCESS_UNAVAILABLE)
            .setEndpoints(0)
            .setApps(Apps.APPS_NOT_CONFIGURED)
            .setTouchUnavailable(false)
            .setTotal(0)
            .setDirect(0)
            .setPartial(0)
            .setAccessibility(0)
            .setVirtual(0)
            .setSynthetic(0)
            .setDebugUnavailable(false)
            .setDeveloper(Reading.READING_UNKNOWN)
            .setUsb(Reading.READING_UNKNOWN)
            .setWireless(Reading.READING_UNKNOWN)
            .setDebuggable(Reading.READING_UNKNOWN)
            .setAttached(Reading.READING_UNKNOWN)
            .setHistory(History.HISTORY_OFF)
            .setAdded(0)
            .setRemoved(0)
            .setChanged(0);
    }

    private static GuardSample.Builder guard() {
        return GuardSample.newBuilder().setVersion(1)
            .setSignature(Baseline.BASELINE_NOT_CONFIGURED)
            .setDex(Baseline.BASELINE_NOT_CONFIGURED)
            .setTraced(Reading.READING_UNKNOWN);
    }

    private static SyntheticProofSample.Builder syntheticProof() {
        return SyntheticProofSample.newBuilder().setVersion(1)
            .setChain(Chain.CHAIN_UNAVAILABLE)
            .setRevocation(Revocation.REVOCATION_NOT_CHECKED)
            .setFreshness(Freshness.FRESHNESS_UNKNOWN)
            .setScope(Scope.SCOPE_NONE)
            .setHardwareClaim(false)
            .setCrossDifferences(0);
    }

    @Test public void rejectPartialOversizedUnknownDuplicateAndMisroutedFrames() {
        byte[] frame = guard().build().toByteArray();
        assertEquals(PlatformFacts.Reading.UNKNOWN, PlatformAdmission.guard(frame).traced);
        assertThrows(Rejection.class, () -> PlatformAdmission.syntheticProof(frame));
        assertThrows(Rejection.class, () -> PlatformAdmission.guard(new byte[513]));
        assertThrows(Rejection.class, () -> PlatformAdmission.guard(guard().clearTraced().build().toByteArray()));
        assertThrows(Rejection.class, () -> PlatformAdmission.guard(guard().setVersion(2).build().toByteArray()));
        for (int extra : new int[]{8, 40}) {
            byte[] copy = java.util.Arrays.copyOf(frame, frame.length + 2);
            copy[frame.length] = (byte) extra;
            copy[frame.length + 1] = 1;
            assertThrows(Rejection.class, () -> PlatformAdmission.guard(copy));
        }
    }

    @Test public void missingSensorServiceAndUnknownUserAreNotPositive() {
        assertFalse(PlatformAdmission.virtual(virtual().build().toByteArray()).sensors);
        for (VirtualSample.Builder v : new VirtualSample.Builder[] {
            virtual().setAccel(true), virtual().setSamples(16).setSpanMs(100), virtual().setConstant(true),
            virtual().setProfile(Profile.PROFILE_CLONE), virtual().setGl(1), virtual().setHardware(128)
        }) assertThrows(Rejection.class, () -> PlatformAdmission.virtual(v.build().toByteArray()));
    }

    @Test public void forbidContradictoryServiceAndBatteryFacts() {
        for (PostureSample.Builder v : new PostureSample.Builder[] {
            posture().setSettingsUnavailable(true).addServices(1), posture().addServices(34),
            posture().setModems(1), posture().setAbsent(1), posture().setSimBlank(true),
            posture().setZeroVoltage(true), posture().setLocaleDiffers(Reading.READING_YES)
        }) assertThrows(Rejection.class, () -> PlatformAdmission.posture(v.build().toByteArray()));
        PostureSample.Builder max = posture().addAllServices(java.util.Collections.nCopies(64, 63));
        PlatformFacts.Posture admitted = PlatformAdmission.posture(max.build().toByteArray());
        assertEquals(64, admitted.services.size());
        assertThrows(UnsupportedOperationException.class, () -> admitted.services.clear());
        assertThrows(Rejection.class, () -> PlatformAdmission.posture(max.addServices(0).build().toByteArray()));
    }

    @Test public void touchAndHistoryBudgetsAreIndependent() {
        ScreenSample.Builder valid = screen().setTotal(200).setDirect(99).setPartial(101)
            .setHistory(History.HISTORY_ACTIVE).setChanged(128);
        assertEquals(200, PlatformAdmission.screen(valid.build().toByteArray()).total);
        for (ScreenSample.Builder v : new ScreenSample.Builder[] {
            valid.clone().setAdded(1), valid.clone().setTotal(201), valid.clone().setPartial(102),
            screen().setVirtual(1), screen().setSelfTool(true), screen().setEndpoints(1), screen().setRemoved(1),
            screen().addServices(Service.SERVICE_ENABLED), screen().setPointer(Pointer.POINTER_CANDIDATE)
        }) assertThrows(Rejection.class, () -> PlatformAdmission.screen(v.build().toByteArray()));
    }

    @Test public void syntheticCoverageCannotManufactureProof() {
        assertEquals(PlatformFacts.Scope.NONE, PlatformAdmission.syntheticProof(syntheticProof().build().toByteArray()).scope);
        for (SyntheticProofSample.Builder v : new SyntheticProofSample.Builder[] {
            syntheticProof().setHardwareClaim(true), syntheticProof().setCrossDifferences(1),
            syntheticProof().setChain(Chain.CHAIN_REVOKED).setScope(Scope.SCOPE_CHAIN)
                .setRevocation(Revocation.REVOCATION_UNAVAILABLE),
            syntheticProof().setChain(Chain.CHAIN_HARDWARE).setScope(Scope.SCOPE_CROSS_CHECK)
                .setRevocation(Revocation.REVOCATION_SNAPSHOT).setFreshness(Freshness.FRESHNESS_EXPIRED)
        }) assertThrows(Rejection.class, () -> PlatformAdmission.syntheticProof(v.build().toByteArray()));
    }
}
