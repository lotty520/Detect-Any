package com.detectany.fixture;

import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.apptrial.AppSample;
import com.detectany.protocol.apptrial.AppState;
import com.detectany.protocol.endpointtrial.*;
import com.detectany.protocol.memorytrial.MemorySample;
import com.detectany.protocol.memorytrial.Visibility;
import com.detectany.protocol.mounttrial.*;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.platformtrial.Reading;
import com.detectany.protocol.runtimetrial.*;
import com.detectany.protocol.runtimetrial.Comparison;
import com.google.protobuf.ByteString;
import java.util.*;

/** Synthetic v26 client inputs shared by the protocol and external binary tests. */
public final class SyntheticFullSamples {
    private SyntheticFullSamples() {}

    public static VirtualSample.Builder virtual() {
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

    public static PostureSample.Builder posture() {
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

    public static ScreenSample.Builder screen() {
        return ScreenSample.newBuilder().setVersion(1)
            .setRecording(Recording.RECORDING_UNKNOWN)
            .setDisplay(Access.ACCESS_UNKNOWN)
            .setRoute(Route.ROUTE_UNKNOWN)
            .setLocation(Location.LOCATION_UNKNOWN)
            .setAssociation(Association.ASSOCIATION_UNKNOWN)
            .setSelfTool(false)
            .setInput(Input.INPUT_UNKNOWN)
            .setPointer(Pointer.POINTER_UNKNOWN)
            .setEndpoint(Access.ACCESS_COMPLETE)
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

    public static GuardSample.Builder guard() {
        return GuardSample.newBuilder().setVersion(1)
            .setSignature(Baseline.BASELINE_EQUAL)
            .setDex(Baseline.BASELINE_EQUAL)
            .setTraced(Reading.READING_NO);
    }

    public static Map<Slot, byte[]> samples(GuardSample integrity) {
        var rows = new EnumMap<Slot, byte[]>(Slot.class);
        rows.put(Slot.PATHS, FullPaths.newBuilder().setVersion(1)
            .setStates(ByteString.copyFrom(new byte[]{2})).build().toByteArray());
        rows.put(Slot.MOUNTS, MountLayout.newBuilder().setVersion(3)
            .setRound(MountRound.newBuilder().setVersion(2).setCaState(CaState.CA_COMPLETE)
                .setSample(MountSample.newBuilder().setVersion(1).setView(MountView.VIEW_COMPLETE)
                    .setCount(100).setRegistration(Registration.ABSENT)))
            .setCaDirectory(false).setSourceCount(0).setDebugCount(0).setPair(false).setLayoutPoint(false)
            .setShapeConfirmed(false).setEtcDeclared(false).setOverlayConfirmed(false).build().toByteArray());
        rows.put(Slot.PROPERTIES, FullProperties.newBuilder().setVersion(1).addAllPairs(Collections.nCopies(6, 1))
            .setBoot(1).setResidue(false).setDebug(false).setTestKeys(false).build().toByteArray());
        rows.put(Slot.ENDPOINTS, EndpointSample.newBuilder().setVersion(1).setProfile(26)
            .setTable(UnixTable.READ).addRelations(UnixRelation.NONE).build().toByteArray());
        rows.put(Slot.APPS, AppSample.newBuilder().setVersion(1).setState(AppState.UNCONFIGURED).build().toByteArray());
        rows.put(Slot.MEMORY, MemorySample.newBuilder().setVersion(1).setVisibility(Visibility.VISIBLE)
            .setMappings(1).setExecAnon(0).setSmapsRead(true).setLoaders(1).setDirty(0).setDescriptors(0)
            .setUncovered(0).setReviewed(true).setTarget(0).build().toByteArray());
        rows.put(Slot.CODE, IntegritySample.newBuilder().setVersion(1).setState(CodeState.CODESTATE_LOCATED)
            .addAllEntries(Collections.nCopies(5, Entry.ENTRY_EQUAL)).setRelocations(true).build().toByteArray());
        rows.put(Slot.BEHAVIOR, BehaviorSample.newBuilder().setVersion(1).setFailed(false).setAbi(Abi.ABI_ARM64)
            .setChannel(Channel.CHANNEL_COMPLETE).setReply(Reply.REPLY_DIFFERENT).setLegacy(Legacy.LEGACY_DEFAULT)
            .setBridge(Bridge.BRIDGE_CLEAR).addAllComparisons(Collections.nCopies(3, Comparison.COMPARISON_SAME))
            .build().toByteArray());
        rows.put(Slot.INSTRUMENT, InstrumentSample.newBuilder().setVersion(1).setFailed(false)
            .addAllQuality(Collections.nCopies(6, Quality.QUALITY_OK)).setThreads(0).setGlib(0)
            .setRegions(0).setBytesTotal(0).setExternal(0).setTransport(Transport.TRANSPORT_NONE).build().toByteArray());
        rows.put(Slot.VIRTUAL, virtual().build().toByteArray());
        rows.put(Slot.POSTURE, posture().build().toByteArray());
        rows.put(Slot.SCREEN, screen().build().toByteArray());
        rows.put(Slot.GUARD, integrity.toByteArray());
        return rows;
    }
}
