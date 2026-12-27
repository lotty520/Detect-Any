package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable input to offline policy. Only admission constructs these snapshots. */
public final class PlatformFacts {
    private PlatformFacts() {}

    public enum Reading { UNKNOWN, NO, YES }
    public enum Profile { SYSTEM, SECONDARY, GUEST, FULL_USER, WORK, CLONE, PRIVATE, OTHER_PROFILE, UNKNOWN }
    public enum Basis { USER_TYPE, USER_FLAGS, CONFLICT, UNKNOWN }
    public enum Recording { VISIBLE, NOT_VISIBLE, UNKNOWN, UNSUPPORTED, UNAVAILABLE }
    public enum Access { COMPLETE, UNKNOWN, TRUNCATED, UNAVAILABLE }
    public enum Route { DEFAULT, AVAILABLE, SELECTED, REMOTE, UNAVAILABLE, UNKNOWN, TRUNCATED }
    public enum Location { UNKNOWN, DEFAULT, SECONDARY }
    public enum Association { UNKNOWN, NONE, SELF, OTHER }
    public enum Input { PRESENT, NONE, TRUNCATED, UNKNOWN, UNAVAILABLE }
    public enum Pointer { UNKNOWN, INSUFFICIENT, CANDIDATE, NONE, TRUNCATED, UNAVAILABLE }
    public enum History { OFF, WAITING, UNAVAILABLE, TRUNCATED, ACTIVE }
    public enum Apps { NOT_CONFIGURED, UNAVAILABLE, CONFIGURED }
    public enum Service { ENABLED, NOT_LISTED, UNKNOWN }
    public enum Baseline { NOT_CONFIGURED, UNAVAILABLE, EQUAL, DIFFERENT }
    public enum Chain { TIMEOUT, UNAVAILABLE, OLD_DEVICE, REJECTED, SOFTWARE, HARDWARE, REVOKED, EMPTY, ERROR, UNSUPPORTED }
    public enum Revocation { NOT_CHECKED, LIVE, SNAPSHOT, UNAVAILABLE }
    public enum Freshness { UNKNOWN, CURRENT, EXPIRED }
    public enum Scope { NONE, CHAIN, CROSS_CHECK }

    public static final class Virtual {
        public final int builds;
        public final boolean qemu;
        public final boolean cuttlefish;
        public final boolean avd;
        public final int hardware;
        public final boolean arm;
        public final boolean x86;
        public final boolean sensors;
        public final boolean goldfish;
        public final boolean accel;
        public final boolean gyro;
        public final boolean telephony;
        public final int samples;
        public final int spanMs;
        public final boolean constant;
        public final Profile profile;
        public final Basis basis;
        public final int visiblePlusOne;
        public final Reading missing;
        public final Reading mismatch;
        public final Reading path;
        public final boolean renderer;
        public final int gl;

        Virtual(
            int builds,
            boolean qemu,
            boolean cuttlefish,
            boolean avd,
            int hardware,
            boolean arm,
            boolean x86,
            boolean sensors,
            boolean goldfish,
            boolean accel,
            boolean gyro,
            boolean telephony,
            int samples,
            int spanMs,
            boolean constant,
            Profile profile,
            Basis basis,
            int visiblePlusOne,
            Reading missing,
            Reading mismatch,
            Reading path,
            boolean renderer,
            int gl) {
            this.builds = builds;
            this.qemu = qemu;
            this.cuttlefish = cuttlefish;
            this.avd = avd;
            this.hardware = hardware;
            this.arm = arm;
            this.x86 = x86;
            this.sensors = sensors;
            this.goldfish = goldfish;
            this.accel = accel;
            this.gyro = gyro;
            this.telephony = telephony;
            this.samples = samples;
            this.spanMs = spanMs;
            this.constant = constant;
            this.profile = profile;
            this.basis = basis;
            this.visiblePlusOne = visiblePlusOne;
            this.missing = missing;
            this.mismatch = mismatch;
            this.path = path;
            this.renderer = renderer;
            this.gl = gl;
        }
    }

    public static final class Posture {
        public final Reading vpn;
        public final Reading alwaysOn;
        public final int proxies;
        public final boolean incomplete;
        public final boolean settingsUnavailable;
        public final List<Integer> services;
        public final boolean instrumentationThread;
        public final boolean argv;
        public final boolean customClass;
        public final Reading telephony;
        public final int modems;
        public final int loaded;
        public final int absent;
        public final boolean simBlank;
        public final boolean networkBlank;
        public final boolean operatorBlank;
        public final boolean countriesDiffer;
        public final Reading zoneDiffers;
        public final Reading localeDiffers;
        public final Reading present;
        public final int levelPlusOne;
        public final boolean zeroVoltage;
        public final boolean zeroTemperature;
        public final Reading emptySupply;

        Posture(
            Reading vpn,
            Reading alwaysOn,
            int proxies,
            boolean incomplete,
            boolean settingsUnavailable,
            List<Integer> services,
            boolean instrumentationThread,
            boolean argv,
            boolean customClass,
            Reading telephony,
            int modems,
            int loaded,
            int absent,
            boolean simBlank,
            boolean networkBlank,
            boolean operatorBlank,
            boolean countriesDiffer,
            Reading zoneDiffers,
            Reading localeDiffers,
            Reading present,
            int levelPlusOne,
            boolean zeroVoltage,
            boolean zeroTemperature,
            Reading emptySupply) {
            this.vpn = vpn;
            this.alwaysOn = alwaysOn;
            this.proxies = proxies;
            this.incomplete = incomplete;
            this.settingsUnavailable = settingsUnavailable;
            this.services = Collections.unmodifiableList(new ArrayList<>(services));
            this.instrumentationThread = instrumentationThread;
            this.argv = argv;
            this.customClass = customClass;
            this.telephony = telephony;
            this.modems = modems;
            this.loaded = loaded;
            this.absent = absent;
            this.simBlank = simBlank;
            this.networkBlank = networkBlank;
            this.operatorBlank = operatorBlank;
            this.countriesDiffer = countriesDiffer;
            this.zoneDiffers = zoneDiffers;
            this.localeDiffers = localeDiffers;
            this.present = present;
            this.levelPlusOne = levelPlusOne;
            this.zeroVoltage = zeroVoltage;
            this.zeroTemperature = zeroTemperature;
            this.emptySupply = emptySupply;
        }
    }

    public static final class Screen {
        public final Recording recording;
        public final Access display;
        public final Route route;
        public final Location location;
        public final Association association;
        public final boolean selfTool;
        public final Input input;
        public final Pointer pointer;
        public final Access endpoint;
        public final int endpoints;
        public final Apps apps;
        public final List<Service> services;
        public final boolean touchUnavailable;
        public final int total;
        public final int direct;
        public final int partial;
        public final int accessibility;
        public final int virtual;
        public final int synthetic;
        public final boolean debugUnavailable;
        public final Reading developer;
        public final Reading usb;
        public final Reading wireless;
        public final Reading debuggable;
        public final Reading attached;
        public final History history;
        public final int added;
        public final int removed;
        public final int changed;

        Screen(
            Recording recording,
            Access display,
            Route route,
            Location location,
            Association association,
            boolean selfTool,
            Input input,
            Pointer pointer,
            Access endpoint,
            int endpoints,
            Apps apps,
            List<Service> services,
            boolean touchUnavailable,
            int total,
            int direct,
            int partial,
            int accessibility,
            int virtual,
            int synthetic,
            boolean debugUnavailable,
            Reading developer,
            Reading usb,
            Reading wireless,
            Reading debuggable,
            Reading attached,
            History history,
            int added,
            int removed,
            int changed) {
            this.recording = recording;
            this.display = display;
            this.route = route;
            this.location = location;
            this.association = association;
            this.selfTool = selfTool;
            this.input = input;
            this.pointer = pointer;
            this.endpoint = endpoint;
            this.endpoints = endpoints;
            this.apps = apps;
            this.services = Collections.unmodifiableList(new ArrayList<>(services));
            this.touchUnavailable = touchUnavailable;
            this.total = total;
            this.direct = direct;
            this.partial = partial;
            this.accessibility = accessibility;
            this.virtual = virtual;
            this.synthetic = synthetic;
            this.debugUnavailable = debugUnavailable;
            this.developer = developer;
            this.usb = usb;
            this.wireless = wireless;
            this.debuggable = debuggable;
            this.attached = attached;
            this.history = history;
            this.added = added;
            this.removed = removed;
            this.changed = changed;
        }
    }

    public static final class Guard {
        public final Baseline signature;
        public final Baseline dex;
        public final Reading traced;

        Guard(
            Baseline signature,
            Baseline dex,
            Reading traced) {
            this.signature = signature;
            this.dex = dex;
            this.traced = traced;
        }
    }

    public static final class SyntheticProof {
        public final Chain chain;
        public final Revocation revocation;
        public final Freshness freshness;
        public final Scope scope;
        public final boolean hardwareClaim;
        public final int crossDifferences;

        SyntheticProof(
            Chain chain,
            Revocation revocation,
            Freshness freshness,
            Scope scope,
            boolean hardwareClaim,
            int crossDifferences) {
            this.chain = chain;
            this.revocation = revocation;
            this.freshness = freshness;
            this.scope = scope;
            this.hardwareClaim = hardwareClaim;
            this.crossDifferences = crossDifferences;
        }
    }
}
