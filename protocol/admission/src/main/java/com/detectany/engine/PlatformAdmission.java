package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.platformtrial.VirtualSample;
import com.detectany.protocol.platformtrial.PostureSample;
import com.detectany.protocol.platformtrial.ScreenSample;
import com.detectany.protocol.platformtrial.GuardSample;
import com.detectany.protocol.platformtrial.SyntheticProofSample;
import java.util.ArrayList;
import java.util.List;
import static com.detectany.engine.PlatformFacts.*;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.Contract.Error.MALFORMED;

/** Validate whole frames before releasing any observation to policy. */
public final class PlatformAdmission {
    private PlatformAdmission() {}

    private static <T extends Enum<T>> T value(Class<T> type, Enum<?> item) {
        String name = item.name();
        return Enum.valueOf(type, name.substring(name.indexOf('_') + 1));
    }

    public static Virtual virtual(byte[] bytes) {
        VirtualSample s = Wire.virtualTrial(bytes);
        Virtual v = new Virtual(
            s.getBuilds(),
            s.getQemu(),
            s.getCuttlefish(),
            s.getAvd(),
            s.getHardware(),
            s.getArm(),
            s.getX86(),
            s.getSensors(),
            s.getGoldfish(),
            s.getAccel(),
            s.getGyro(),
            s.getTelephony(),
            s.getSamples(),
            s.getSpanMs(),
            s.getConstant(),
            value(Profile.class, s.getProfile()),
            value(Basis.class, s.getBasis()),
            s.getVisiblePlusOne(),
            value(Reading.class, s.getMissing()),
            value(Reading.class, s.getMismatch()),
            value(Reading.class, s.getPath()),
            s.getRenderer(),
            s.getGl());
        require(v.sensors || !(v.goldfish || v.accel || v.gyro || v.telephony), MALFORMED);
        require(v.samples == 0 ? v.spanMs == 0 && !v.constant
            : (v.accel || v.gyro) && v.samples >= 16 && v.spanMs >= 100, MALFORMED);
        require(v.renderer || v.gl == 0, MALFORMED);
        require(v.visiblePlusOne != 1, MALFORMED);
        require((v.profile == Profile.UNKNOWN) == (v.basis == Basis.UNKNOWN || v.basis == Basis.CONFLICT), MALFORMED);
        if (v.basis == Basis.USER_FLAGS) {
            require(v.profile == Profile.SYSTEM || v.profile == Profile.WORK ||
                v.profile == Profile.FULL_USER || v.profile == Profile.OTHER_PROFILE, MALFORMED);
        }
        if (v.basis == Basis.USER_TYPE) {
            require(v.profile != Profile.FULL_USER && v.profile != Profile.OTHER_PROFILE, MALFORMED);
        }
        return v;
    }

    public static Posture posture(byte[] bytes) {
        PostureSample s = Wire.postureTrial(bytes);
        Posture v = new Posture(
            value(Reading.class, s.getVpn()),
            value(Reading.class, s.getAlwaysOn()),
            s.getProxies(),
            s.getIncomplete(),
            s.getSettingsUnavailable(),
            s.getServicesList(),
            s.getInstrumentationThread(),
            s.getArgv(),
            s.getCustomClass(),
            value(Reading.class, s.getTelephony()),
            s.getModems(),
            s.getLoaded(),
            s.getAbsent(),
            s.getSimBlank(),
            s.getNetworkBlank(),
            s.getOperatorBlank(),
            s.getCountriesDiffer(),
            value(Reading.class, s.getZoneDiffers()),
            value(Reading.class, s.getLocaleDiffers()),
            value(Reading.class, s.getPresent()),
            s.getLevelPlusOne(),
            s.getZeroVoltage(),
            s.getZeroTemperature(),
            value(Reading.class, s.getEmptySupply()));
        require(!v.settingsUnavailable || v.services.isEmpty(), MALFORMED);
        for (int mask : v.services) {
            require((mask & 2) != 0 || mask <= 1, MALFORMED);
            require((mask & 32) == 0 || (mask & 16) != 0, MALFORMED);
        }
        require(v.telephony == Reading.YES || v.modems == 0, MALFORMED);
        require(v.loaded + v.absent <= v.modems, MALFORMED);
        require(v.loaded > 0 || !(v.simBlank || v.networkBlank || v.operatorBlank || v.countriesDiffer), MALFORMED);
        require(!v.countriesDiffer || !(v.simBlank || v.networkBlank), MALFORMED);
        require(v.zoneDiffers == Reading.YES || v.localeDiffers == Reading.UNKNOWN, MALFORMED);
        require(v.present == Reading.YES || (v.levelPlusOne == 0 && !v.zeroVoltage && !v.zeroTemperature
            && v.emptySupply == Reading.UNKNOWN), MALFORMED);
        return v;
    }

    public static Screen screen(byte[] bytes) {
        ScreenSample s = Wire.screenTrial(bytes);
        List<Service> services = new ArrayList<>();
        for (Enum<?> service : s.getServicesList()) services.add(value(Service.class, service));
        Screen v = new Screen(
            value(Recording.class, s.getRecording()),
            value(Access.class, s.getDisplay()),
            value(Route.class, s.getRoute()),
            value(Location.class, s.getLocation()),
            value(Association.class, s.getAssociation()),
            s.getSelfTool(),
            value(Input.class, s.getInput()),
            value(Pointer.class, s.getPointer()),
            value(Access.class, s.getEndpoint()),
            s.getEndpoints(),
            value(Apps.class, s.getApps()),
            services,
            s.getTouchUnavailable(),
            s.getTotal(),
            s.getDirect(),
            s.getPartial(),
            s.getAccessibility(),
            s.getVirtual(),
            s.getSynthetic(),
            s.getDebugUnavailable(),
            value(Reading.class, s.getDeveloper()),
            value(Reading.class, s.getUsb()),
            value(Reading.class, s.getWireless()),
            value(Reading.class, s.getDebuggable()),
            value(Reading.class, s.getAttached()),
            value(History.class, s.getHistory()),
            s.getAdded(),
            s.getRemoved(),
            s.getChanged());
        require(v.endpoint == Access.COMPLETE || v.endpoints == 0, MALFORMED);
        require(v.apps == Apps.CONFIGURED || v.services.isEmpty(), MALFORMED);
        require(!v.touchUnavailable || v.total == 0, MALFORMED);
        require(v.direct + v.partial <= v.total && v.accessibility <= v.total
            && v.virtual <= v.total && v.synthetic <= v.total, MALFORMED);
        int events = v.added + v.removed + v.changed;
        require(events <= 128 && (v.history == History.ACTIVE || events == 0), MALFORMED);
        require(!v.debugUnavailable || (v.developer == Reading.UNKNOWN && v.usb == Reading.UNKNOWN
            && v.wireless == Reading.UNKNOWN && v.debuggable == Reading.UNKNOWN && v.attached == Reading.UNKNOWN), MALFORMED);
        require(v.display == Access.COMPLETE || v.location == Location.UNKNOWN, MALFORMED);
        require(v.location != Location.UNKNOWN || (!v.selfTool && v.association != Association.SELF), MALFORMED);
        require(v.association == Association.UNKNOWN || (v.display == Access.COMPLETE &&
            v.route != Route.UNKNOWN && v.route != Route.UNAVAILABLE && v.route != Route.TRUNCATED), MALFORMED);
        require((v.input == Input.UNAVAILABLE) == (v.pointer == Pointer.UNAVAILABLE), MALFORMED);
        require((v.input == Input.TRUNCATED) == (v.pointer == Pointer.TRUNCATED), MALFORMED);
        require(v.input != Input.UNKNOWN || v.pointer == Pointer.UNKNOWN, MALFORMED);
        require(v.pointer != Pointer.CANDIDATE || v.input == Input.PRESENT, MALFORMED);
        return v;
    }

    public static Guard guard(byte[] bytes) {
        GuardSample s = Wire.guardTrial(bytes);
        Guard v = new Guard(
            value(Baseline.class, s.getSignature()),
            value(Baseline.class, s.getDex()),
            value(Reading.class, s.getTraced()));
        return v;
    }

    public static SyntheticProof syntheticProof(byte[] bytes) {
        SyntheticProofSample s = Wire.syntheticProofTrial(bytes);
        SyntheticProof v = new SyntheticProof(
            value(Chain.class, s.getChain()),
            value(Revocation.class, s.getRevocation()),
            value(Freshness.class, s.getFreshness()),
            value(Scope.class, s.getScope()),
            s.getHardwareClaim(),
            s.getCrossDifferences());
        boolean checked = v.chain == Chain.HARDWARE || v.chain == Chain.REJECTED ||
            v.chain == Chain.SOFTWARE || v.chain == Chain.REVOKED;
        require(checked == (v.revocation != Revocation.NOT_CHECKED), MALFORMED);
        require(v.scope == (v.chain == Chain.HARDWARE ? Scope.CROSS_CHECK :
            checked ? Scope.CHAIN : Scope.NONE), MALFORMED);
        boolean usable = v.revocation == Revocation.LIVE || v.revocation == Revocation.SNAPSHOT;
        require(usable == (v.freshness == Freshness.CURRENT), MALFORMED);
        require(v.freshness != Freshness.EXPIRED || v.revocation == Revocation.UNAVAILABLE, MALFORMED);
        require(v.chain != Chain.REVOKED || usable, MALFORMED);
        require(v.chain == Chain.REJECTED || !v.hardwareClaim, MALFORMED);
        require(v.scope == Scope.CROSS_CHECK || v.crossDifferences == 0, MALFORMED);
        return v;
    }
}
