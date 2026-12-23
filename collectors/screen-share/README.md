# Display events in an Android host

The `:collectors:screen-share` Android library provides an optional, process-local display event monitor for the C12 collector. It works from API 24 and requires no additional permission, provider, service, UI framework or Activity changes.

## Install

Use the existing application class in your host. Install on the main thread before the first Activity starts. In a multi-process host, call this only in processes that own UI you want to observe.

```kotlin
import android.app.Application
import com.detectany.collectors.screenshare.DisplayEventMonitor

class HostApplication : Application() {
    private lateinit var displayEvents: AutoCloseable

    override fun onCreate() {
        super.onCreate()
        displayEvents = DisplayEventMonitor.install(this)
    }
}
```

Java hosts call `DisplayEventMonitor.install(this)` from `Application.onCreate()`. Each caller owns one handle. Keep it for the desired SDK lifetime. For explicit SDK shutdown, call `displayEvents.close()` on the main thread. Repeated closes are safe. The last close releases the display listener and lifecycle callbacks. Android normally ends the process without an application termination callback.

The SDK starts observation at the next Activity start callback, including when installed late. There is no retroactive lookup. Overlapping started Activities share one listener. Stopping the last Activity clears the window, with a one-second grace period for configuration changes. Scans never register a new listener. The independent screen recording and input probes keep their existing integration requirements.

## Read a scan

Run the host's existing L2 or L3 pipeline with `ScreenShareCollector`. Read `CollectorResult.meta` for `CollectorId.C12_SCREEN_SHARE`. An absent result or absent state provides no observation.

| `screen.displayEvents` | Meaning |
| --- | --- |
| Absent | No SDK observation was reported for this scan |
| `WAITING` | Installed, waiting for a foreground Activity |
| `ACTIVE` | The following three decimal strings are available |
| `UNAVAILABLE` | Lifecycle or display registration failed, or cleanup was unsuccessful |
| `TRUNCATED` | Events were dropped within the 60-second window. Counts are withheld |

`screen.displayAdded`, `screen.displayRemoved` and `screen.displayChanged` count callbacks for non-default logical displays during the current observation, up to the last 60 seconds. At most 128 events are retained. Repeated scans read the same window. No display names, identifiers, event timestamps or media are exported.

## Interpret a cold start

If a private display already exists when observation begins, the host may see zero secondary displays and receive only a removal callback later. Android filters the display list by the caller's access. Repeating a scan cannot recover earlier callbacks. `ACTIVE` describes the listener. Zero counts mean no callbacks were observed in the window.

A separate app can produce the same add/remove sequence with an empty private display that never mirrors anything. Never subtract counts to estimate active displays or infer mirroring or remote control from a callback. These observations add no findings, score or standard JSON fields.

Codec queries cannot fill this gap. Android reports supported encoders and concurrency limits. `MediaCodec.getMetrics()` covers the specific codec instance held by the caller. Neither identifies another app mirroring the host's screen.

## Build

Run `./gradlew :collectors:screen-share:assembleRelease` to build the module AAR. Within this repository use the Gradle project dependency so its model, native and platform dependencies are resolved. The module AAR alone does not bundle the entire detection engine.
