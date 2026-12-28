# Detection coverage and scoring

**English** | [简体中文](detection.zh-CN.md)

> This guide follows `main`. The [v0.7.0 diagnostic APK](https://github.com/lotty520/Detect-Any/releases/tag/v0.7.0) bundles database v24. The root assessment, v26 checks and updated R203/R204 descriptions below apply to subsequent development builds.

Each collector inspects one part of the device environment. The engine runs the selected collectors in parallel, evaluates rules and builds a report with findings, scores and coverage.

## Root assessment

In **Threats**, L2 and L3 show at most one root assessment. Tap a supporting item to inspect the original evidence. Clear the strength filter to restore the full assessment. Switching languages keeps the same evidence.

- **Suspected ROOT** identifies specific traces, such as a configured executable file or an exact framework property. A permission denial alone cannot establish root.
- **Confirmed ROOT** requires either an approved kernel response or an approved combination of mount and module evidence from the same scan. Neither establishes that this app has root privileges.
- **ROOT & Hide** requires confirmed root plus independent evidence of concealment. It does not identify a particular hiding tool.

One mount check pairs an exact APatch overlay on `/system/etc` with a visible Hybrid Mount module directory. A filesystem type check must corroborate that same overlay. Tap the mount for its type check and the module for its directory evidence. These traces can appear together under **Suspected ROOT** while validation is pending. A missing `su` file is insufficient to infer concealment.

Only the suspected tier is enabled today. The two higher tiers require validation with real devices and controls. No assessment means there was insufficient evidence or the check was outside the scan tier. The overall verdict considers all risks and can differ from the root assessment. This explanation adds no points and is available only in the app. JSON exports retain the underlying findings.

## Collector catalog

L1 Quick runs C1 and C3. L2 Full runs C1 through C12. L3 Deep adds C13. Individual checks depend on the Android version, hardware and permissions.

| ID | Area | Examples of observations |
| --- | --- | --- |
| C1 | Filesystem | Known paths and inconsistent file access results |
| C2 | Mounts and system CAs | Overlay and ART compiler mounts, backing directories and matching system certificate authorities |
| C3 | Properties | Boot state, build fields and framework properties |
| C4 | Endpoints | Visible local sockets associated with known tools |
| C5 | Applications | Visible package signatures and APK contents when configured locally |
| C6 | Process memory | Loaded libraries and differences between memory maps and the loader's view |
| C7 | Code integrity | Function entry bytes and imported function addresses |
| C8 | Runtime behavior | Differences between operating system interfaces and security policy observations |
| C9 | Instrumentation | Local service responses, thread names and executable mappings |
| C10 | Virtual environments | Users, profiles, other installations of this app, emulator properties, sensors, graphics and container traces |
| C11 | Device settings and behavior | VPN, proxy, accessibility, SIM and battery state |
| C12 | Screen sharing | Debugging state, virtual displays, overlays and remote desktop indicators |
| C13 | Key attestation | Certificate chain, revocation information and consistency of attested fields |

C1 counts scheduled paths as present, absent or inaccessible. Open **Capabilities → Filesystem & Mounts** to see how many paths were resolved (present plus absent) and how many were inaccessible. Errors are a subset of inaccessible paths. The optional `paths` object on the C1 coverage row contains the same counts in JSON. A permission denial carries no risk points. A path can pass an existence check while Android denies access to its metadata, so that combination alone does not establish a hook.

At L2 and L3, C1 reports a visible Hybrid Mount kernel module directory as weak evidence. That directory alone cannot identify the host framework or the active mount mode.

C2 can also identify a configured parent and child mount without Hybrid Mount. The bundled profile matches an `APatch` tmpfs at `/debug_ramdisk` and a directly attached `APatch` devpts at `/debug_ramdisk/pts` in the same snapshot. The pair contributes one weak finding to **Suspected ROOT**. A directory alone, a partial match or a second mount at either location is insufficient.

With signature database v26, C2 can also check for a separate terminal filesystem under the debug ramdisk. It compares filesystem types and device metadata with the system terminal directory. This observation alone cannot identify the provider. If the system overlay entry is missing from a stable mount table, C2 can compare the configured source in mount statistics against the filesystem type and the mounts used by open files. Each check can supply one weak trace when its original evidence is absent. Neither check can confirm ROOT or concealment, and corroborating a reported mount adds no points.

C2 matches the exact `APatch` source label on an overlay mount. A module directory name containing `magisk` cannot establish Magisk attribution. For an overlay at `/system/etc`, the `statfs` field shows whether the filesystem type agrees with the mount table (`match`, `mismatch` or `unavailable`). This check adds no extra points. A mount label alone cannot establish kernel interface access.

C2 also checks whether a single Android Runtime (ART) compiler is mounted from a module on the data partition. The active and versioned ART component must agree on the original filesystem, and only the active compiler path may have that extra mount. An updated system package under `/data/apex` alone is insufficient. When the module is known, the root assessment links to the original finding. Otherwise one weak observation is shown without a module name. Neither case establishes injection into this app.

An L3 software attestation chain claiming hardware protection remains a separate attestation anomaly. It cannot elevate an ART mount to **Confirmed ROOT** or **ROOT & Hide**.

C2 excludes six verified read-only vendor overlay layouts from R104. The mount point, root, source, flags and ordered lower directories must match the observed layout. The entries still count toward total mounts. An extra layer, a writable mount or a recognized provider keeps the original evidence checks. The exception is independent of the device brand and model.

C2 checks system certificate authorities (CAs) visible to the app even when the mount table is unavailable. It skips user certificate entries. A match such as `system_ca.reqable` identifies a certificate profile. It cannot establish whether traffic is being intercepted. If the scan also reports a temporary CA directory mount, both findings appear in the report and only the profile contributes weight.

The bundled profiles cover specific certificate subjects used by Reqable, Charles, Burp Suite, Fiddler, mitmproxy and HTTP Toolkit. Custom or different subjects can go unmatched. A profile name alone does not identify the installer.

C11 checks the app network for VPN transport, reads visible always-on settings, and looks for HTTP, HTTPS, SOCKS, default, link, automatic (PAC) and global proxy settings. It reports at most one proxy and one VPN finding per scan, both grade C. An always-on setting alone does not establish an active connection. The scan does not download PAC scripts or include proxy addresses, script URLs or VPN package names in these findings.

For a proxy on the app's current link, the report includes `proxyLink` (WIFI, VPN, OTHER or UNKNOWN) and `linkProxyType` (HTTP or PAC). A VPN over Wi-Fi can advertise both transports. Its own link proxy is labeled **HTTP proxy on VPN** or **Automatic proxy (PAC) on VPN**. The separate **VPN active** finding can appear without a proxy. Process, default and global settings alone cannot identify the link. These observations do not establish how a particular request was routed.

When the app uses a VPN, C11 also checks separate Wi-Fi networks visible to the app. The optional `additionalWifiProxyTypes` field lists their proxy settings (HTTP, PAC or both). A VPN advertising Wi-Fi transport alone cannot produce this field. Both links share one proxy finding and score. The scan cannot tell which Wi-Fi connection, if any, carries the VPN traffic.

When a system CA profile and a proxy configuration or active VPN appear in the same scan, the CA details and JSON `networkContext` field show which conditions co-occurred. This adds no score and does not tie the connection to the certificate or product.

### Users and profiles

After L2 or L3, open **Users & profiles** from the scan summary or **Capabilities**. **Visible app installs including self** counts the current installation once plus the distinct eligible targets returned by Android. **Installs by user type** breaks that total down by type. The visible user count can be higher if some users have no installation. The card also shows the current user's type and flags, the classification basis, and the number of other installations in work profiles. These local details stay out of the exported report.

On Android 15 or later, the app checks each target's user type and profile flags separately. A system user, a work profile and a clone profile can each have one copy. If Android withholds a target's type, the card retains whatever the flags establish and counts unresolved targets separately. A legacy manufacturer hint or a remaining unidentified installation cannot establish a clone.

| Observation | How to interpret it |
| --- | --- |
| Work profile | Android 11 and later can identify a managed profile independently of the general profile flag available from Android 13. |
| R303 · Cloned user profile | Requires an explicit Android clone profile type and no conflicting flags. The type lookup uses Android 15 or later. A non-managed profile alone leaves the subtype unresolved. A confirmed clone retains its existing weak weight. |
| R307 · App installed in other profiles | On Android 9 or later, the card shows R307 when Android returns other enabled profiles with this app. The count excludes this user and duplicates. Android 15 or later can identify work profiles among these targets. R307 is a local label and adds no finding or points. |

R303 and R307 can occur independently. A clone in another profile does not trigger R303 for the current installation. Installation in a work profile is a legitimate way to get R307. The count cannot establish simultaneous use or the number of accounts. Zero other installations can miss hidden, disabled or unrelated users. Checks of the process UID and data directory run independently of profile classification.

See [Android user types](https://source.android.com/docs/devices/admin/multi-user), [launcher visibility](https://developer.android.com/reference/android/content/pm/LauncherApps#getLauncherUserInfo(android.os.UserHandle)) and [cross-profile targets](https://developer.android.com/reference/android/content/pm/CrossProfileApps#getTargetUserProfiles()).

### App container observations

R302 can include a discrepancy in process ownership (weak) or a private directory whose path does not contain the app's package name (medium). The first check compares the process with its packages and the first UID in the control group. The second can miss a nested path containing the app's name. Reports omit the directory and its hash.

L2 and L3 also check for **Suspected DroidPlugin hosting** (R302, weak). The app's own native library must resolve to its installation, while the engine and bridge must load together from a separate installation in the same process. This counts once, even if several mappings are missing. It works with local app lists disabled. It cannot identify a host product or establish malicious intent.

In a debug build, open **Capabilities → Container diagnostics** after L2 or L3. The card compares ownership, the private directory and the primary APK for that scan. A common owner can help explain an existing finding. The comparison adds no points and stays out of JSON. A normal result describes only the available observations.

### USB debugging and remote control

After L2 or L3, tap **Development & debugging** in the scan summary to open all eight observations in **Threats**. The same group appears under **Capabilities**. The count includes unknown readings. The group remains available with zero findings and disappears when you filter by evidence grade. These observations carry no points and do not affect the risk count or scan comparison. The standard risk export omits this local context.

| Observation | What the app can establish |
| --- | --- |
| Developer options, USB debugging, wireless debugging | An observed value of 1 appears as Yes. Zero, unavailable or invalid readings appear as Unknown because Android can mask settings. The wireless setting is best effort from Android 11. |
| Power source | Android reports NONE, AC, USB, WIRELESS or DOCK. Unavailable or unrecognized readings appear as UNKNOWN. Android may classify power from a computer as AC. |
| ADB connected, current ADB host authorized | Unknown. An ordinary app cannot confirm either from a setting, power source or an attached debugger. |
| App debuggable | Whether Android allows debugging this installed app build. |
| Managed debugger attached | Whether the Android runtime reports a debugger attached to this process. This observation does not cover all native tracing. |

The managed debugger reading carries no points. R204 uses a separate read of this process at scan time. A failed read cannot confirm that tracing ended. R203 includes instrumentation indicators such as local endpoints, which alone cannot prove that this app is instrumented. Multiple matches on the same mapping remain visible and count once.

### Screen visibility and input

On Android 15 and later, R502 (grade C) means Android reported an activity under this app's UID in a recording. Earlier releases report this check as unsupported. If Android does not report this app in a recording, another mirroring method can still transmit its screen. A default display and no secondary displays cannot rule that out. On older platforms where access is allowed, R501 (grade C) can identify a matching abstract transport endpoint. This cannot confirm an active stream.

R504 (grade C) requires the app's current secondary display to match a calibrated tool name with a stable route check and no conflicting presentation evidence. A selected video route alone does not establish mirroring. Display names cannot establish ownership. ADB, charging and the presence of an input device add no remote-control evidence. R503 remains available for historical reports. New pointer candidates are unscored pending separate device validation.

Capabilities shows recording visibility, video routing, display position and input observations. Unavailable or incomplete checks cannot rule out sharing. Screen observations never include device or display names in exported reports.

See [Android global settings](https://developer.android.com/reference/android/provider/Settings.Global) for restrictions on third-party reads and [ADB](https://developer.android.com/tools/adb) for the host authorization process.

### Local app lists

An optional, Git-ignored `local/risk-apps.json` configures debug builds. This example uses fictional packages. Only `schemaVersion` is required.

```json
{
  "schemaVersion": 1,
  "apps": [
    {"id": "app.demo", "packageNames": ["org.example.demo"], "framework": "demo", "category": "AUTOMATION", "confidence": "C"}
  ],
  "appPaths": [
    {"id": "path.demo", "path": "/data/data/org.example.demo", "category": "AUTOMATION", "confidence": "C"}
  ],
  "remoteDesktop": {"org.example.remote": "Demo"},
  "automationPackages": ["org.example.service"],
  "componentMarkers": ["exampleservice"],
  "accessibilityAllowlist": ["org.example.trusted"]
}
```

Rebuild after editing. C5 accepts optional `dexStrings` and `certPins` arrays on each app. Only C5 package names generate Android visibility queries. C12 can recognize remote desktop packages already visible to the app. C1 uses the configured data paths. C11 matches enabled services against the last three lists. Use lowercase substrings for `componentMarkers`.

Without the file, with `-PDA_LOCAL_APP_LISTS=false`, or in release builds, C5 reports that it is unconfigured. C11 can still observe enabled services and skips identified system services when the allowlist is empty. Touch, display and mount observations remain available. Signed updates cannot activate these lists. The JSON and generated manifest can be extracted from a configured debug APK. Keep those APKs, merged manifests and reports private.

### Accessibility and touch evidence

For each enabled accessibility service outside the allowlist, C11 shows a report-local service number and, when available, its ability to retrieve window content, dispatch gestures and take screenshots. The event mask and package scope describe subscriptions. The report includes the scope count without listing subscribed packages. Missing service details appear as unknown. Capabilities do not change the grade or establish what a service did.

C12 samples up to 200 touch events received by this activity in the last 60 seconds. Leaving the activity clears the sample when it stops. With at least 30 events, C12 reports a grade C observation if more than 30% carry the accessibility event flag. The flag cannot identify the originating service.

One obscured event can produce a single grade C finding (`overlay.touch_obscured`). It separates touches through an obscured area from touches elsewhere on a partly obscured window (Android 10 and later). Each type counts a gesture once, even if it includes many moves. A gesture may appear in both counts. Duration sums milliseconds between consecutive samples of the same type in the same gesture. A single sample contributes zero milliseconds. These observations cannot identify the covering app or measure how long its window was visible. Android may block touches before the app receives them.

## Risk report

1. **Summary** shows a score, rating, verdict and coverage. Ratings follow the gauge bands. Low covers 0–39, medium 40–69 and high 70–100. A score below 40 with limited or incomplete coverage appears as unrated. A medium rating can include conclusive evidence. The verdict depends on evidence independence.
2. **Risk types** lists only observed types. Tap a code to inspect its findings. The types describe observations and do not establish intent. The scan comparison uses the codes and the score.
3. **Direct evidence** includes the rule ID, collector, grade, framework when available, details and observations. Multiple observations can share one rule ID.

Sensitive rule references are local to one report. Use evidence indices within a report and risk codes across scans.

The **App list** section keeps C5, local app data directories and C12 installed remote support packages separate. These observations cannot create a risk type, add rule bonuses or change the verdict. An enabled accessibility service observed in system settings remains direct evidence. An enabled service alone cannot establish remote control.

### JSON version 3

| Field | Contents |
| --- | --- |
| `summary` | `score`, `rating` (LOW, MEDIUM, HIGH or INSUFFICIENT), `conclusive`, `coverage` |
| `riskTypes[]` | Stable `code`, display `name` and zero-based `evidenceIndices` into `findings` |
| `appListEvidence[]` | Zero-based indices of unscored observations in the same array |
| `findings[]` | Observations with `source` set to DIRECT or APP_LIST |

Each finding has exactly one reference. For example, `riskTypes[0].evidenceIndices = [1, 3]` selects the second and fourth findings. Never resolve indices against the deduplicated `evidenceVector`. Export hides installed package names, local path values and content probes in app-list evidence. Rule IDs and framework names can still identify a product. Review service details before sharing.

The export retains the earlier top-level score, verdict and diagnostic fields. Framework weights and categories reflect scoring inputs. Readers with strict schemas need the new fields. Reports from versions 1 and 2 lack the type index and source labels. The device certification log retains its independent version 2 format.

When reading a saved report, use `ReportExporter.readRedacted(json)`. It replaces directory and hosting details with fixed descriptions and removes their raw fields. For process ownership, it retains only the exact strings `true` or `false` for `pkgMissing` and `cgroupMismatch`. This also applies to reports without a schema version. Reading preserves historical scores, verdicts, evidence order and existing indices. It does not add new hosting findings or change the original file.

### Risk codes

| Codes | Observations |
| --- | --- |
| R101–R107 | R101 kernel root, R102 userspace root, R103 boot integrity, R104 system mounts, R105 concealment, R106 attestation, R107 development build |
| R201–R206 | R201 hook, R202 Zygisk, R203 instrumentation indicators, R204 process tracing at sample time, R205 app integrity, R206 memory mappings |
| R301–R305 | R301 emulator, R302 virtual environment, R303 cloned user, R304 sensors, R305 battery telemetry |
| R401–R405 | R401 enabled accessibility services, R402 automation, R403 accessibility input, R404 synthetic input, R405 test instrumentation |
| R501–R505 | R501 screen sharing, R502 recording, R503 remote control indicators, R504 virtual display, R505 obscured touch |
| R601–R604 | R601 VPN, R602 proxy, R603 system certificates, R604 other network trust indicators |
| R701–R704 | R701 device identity, R702 location, R703 camera, R704 time zone and SIM mismatch |
| R801, R803 | R801 SIM state, R803 SIM country mismatch |
| R999 | Other historical observations |

## How the verdict works

| Grade | Base weight | Example | Effect |
| --- | ---: | --- | --- |
| A | 40 | A verified-boot contradiction | One A finding is conclusive |
| B | 15 | A recognized instrumentation protocol response | Two B findings must have distinct rule IDs and distinct evidence domains |
| C | 5 | A residual path or a configuration setting | An individual trace only contributes weight |

A domain is the attributed framework when available, otherwise the finding category. Two B findings about the same framework cannot establish an independent pair. The one C-only rule requires designated indicators in **all three** subsystems associated with a virtual device — SIM absence, battery anomalies and absent sensors. Three battery traces alone cannot satisfy it.

The engine counts duplicate evidence once per scan and applies each matching rule's weight once. It groups the weights by domain and uses square roots to reduce the effect of repeated signals in one domain. The default score range is **0–49** for an inconclusive result and **50–100** for a conclusive result. The verdict determines the range.

## Compare two scans

Read coverage before comparing scores. A complete scan covers the scheduled collectors. A limited scan has a known gap. Retry an incomplete scan before drawing conclusions.

The app compares adjacent scans with the same scope and complete coverage. It also allows matching platform limits on C1, C4 or both when the path counts match and neither scan has a finding from a limited collector. JSON reports include coverage from schema version 2 onward.

See [threat model and limits](boundaries.md) for situations where evidence can be misleading or unavailable.
