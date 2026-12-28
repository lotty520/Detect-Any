# Observation exchange pilot

Build from the repository root with JDK 17 or newer. This independent Gradle build uses Maven Central and the existing wrapper. It does not configure the Android build.

```sh
./gradlew -p protocol :wire:generateProto
./gradlew -p protocol clean build
```

The source of truth is `wire/src/main/proto/contract.proto`. Java Lite sources and the descriptor set are generated under `wire/build`. Never commit build output. Production transport, device rollout and remote authentication are outside this pilot.

## Version history

- 1.0.0-pilot, 2026-12-25. Initial unpublished binary contract, with explicit scalar presence, per-item registered payloads and a restricted response. The application major is 1. Compatible minors can use ignorable extension tags 1000 through 1999. An incompatible change requires a new major.
- The registry in `wire/src/main/resources/detectany/v1.registry` assigns numeric identifiers per namespace. Keep retired identifiers allocated. The companion `v1.fields` ledger records the original spelling, number and type of every field and the ordered enum domains. Preserve both names and numbers with protobuf reservations on deletion. Review changes to both ledgers independently of generated code.

## Field policy

`!` requires explicit presence including zero, `?` denotes conditional presence and `*` denotes a bounded list. The next three columns are the occurrence cap and inclusive minimum and maximum per value. For embedded messages and byte strings the unit is encoded bytes. Scalar lists accept packed or unpacked values and count elements. Zero is invalid for enums. The final column limits use to request/plan binding, observations, coverage diagnostics or the public response. No free-form text is part of this contract.

## Pilot budgets and slots

The per-request maxima are 18 KiB framed input, 16 KiB envelope, 6 KiB block, 4 KiB payload, depth 8, 4096 field operations, 65536 cumulative message bytes, 16 ignored fields totalling 256 bytes and 128 references. These are test ceilings. They do not replace deployment measurements. No compressed input is accepted.

The fixed offline context uses Android native build 1, plan 1, plan/config/registry versions 1, and the public v26 quick scope. A plan item binds its capability, implementation, source role, target set, budget and window. Item numbers are independent from capability numbers. The slot numbering below applies only within the selected target set.

| Capability | Authorized rows | References |
| --- | --- | --- |
| file.target | Ordered targets 1..4, observation equals target. Only present direct readings carry file kind and execute bit | No references |
| property.target | Initial targets 2..17. Predicate observations 101 and 102 use target 2 and 10 respectively | One initial read, same target |
| property.pair | Ordered relations 1..6, targets 1..6. A missing initial side allows a supplemental read at observation 100 + its initial target | Left then right from the initial item or this pair's supplemental read. Left target is 6 + 2 times the zero-based pair index |
| property.boot | Target 1. Initial observation 1 and direct recheck 2 | No references. Only an executed null recheck can trigger fallback |

Direct reads retain completeness. Derived conditions and relations cannot carry raw values. All references use the authorized scan, item and observation. The approved predicate constants stay on device. Coverage counts primary targets, never additional comparisons or rechecks.

## Build isolation

The Java 17 build keeps descriptor checks in a host-only test project. Portable code compiles against Java 8 APIs and remains subject to the repository's API 24 guard. The strategy and formatter each depend only on the model. Admission consumes the model and generated wire types. Run `./gradlew -p protocol verifyIsolation` to check the dependency graph. Code generation uses a platform-specific Maven Central protoc executable under the module build directory. For a repeat offline check after resolving dependencies, remove Android SDK environment variables and run `./gradlew -p protocol --offline clean build`.

## Binary entry points

Use `Wire.request`, `Wire.grant`, `Wire.submission` and `Wire.response` with one bounded uncompressed message. The transport must cap the frame before allocating its byte array. Each entry point checks size before taking an owned copy. Do not call the generated parser on untrusted input first. Unknown ignorable fields are charged and discarded. The scanner never uses reconstructed bytes as the replay identity.

Ambiguous item identity, invalid outer binding and cumulative limit exhaustion reject the frame. Within an attributable item, malformed payloads and duplicate blocks isolate the whole item. The decoder omits raw payload bytes from returned headers. Only admission may turn decoded blocks into strategy inputs.

## Admission

`PilotPlan` represents a pre-authorized v26 offline fixture. Never use incoming messages to instantiate the trusted plan. Pass it with original bytes to `Ingress.validate`. The adapter checks binding, preserves the plan denominator and returns immutable items in plan order. A rejected frame raises a bounded reason. A rejected item has no facts or trusted counts. Unknown enrolled payload versions are not interpreted. A missing or invalid prerequisite cannot satisfy a relation. Optional failures remain visible without filling a required slot.

`admission/src/test/resources/legacy-l1.status` and `legacy-l1.scope` are frozen copies of the reviewed public Android fixtures. Run `./gradlew -p protocol :admission:test` for the required/optional matrix. These fixtures do not require a live device or a server. An eligible input is not an authorization decision.

## Pilot freeze

`v1-pilot.sha256` pins the unpublished schema, field policy, registry and two v26 fixture files. Run `(cd protocol && shasum -a 256 -c v1-pilot.sha256)` to check them. A registry or fixture change requires a compatibility review, a new replay and a version entry. CI also compares the two fixture copies with their Android originals.

The v26 replay compares normalized admitted facts under one snapshot with the previously recorded legacy expectations. Negative controls drop the native error mismatch, independent tag condition, boot recheck or failure count. Each must collapse distinct expected outcomes. These controls do not implement a scorer. The device projector is limited to rebuilding approved row fields. The device and host integrations below use explicit local test configurations. No production collection service, persistence or business action is enabled.

## Offline vertical slice

The Android test source sets opt in with `-PDA_PILOT=true`. With this flag alone the installed application keeps the original pipeline. The separate Debug L1 and L2 routes below require a second flag. Neither trial configures a remote endpoint, persistent credentials or outbound requests.

| Artifact | Role | Production dependencies |
| --- | --- | --- |
| collector-runtime | Authorized slots, bounded scheduling and evaluation client | wire |
| engine-model | Immutable observations and finalized evidence trace | none |
| admission | Fixed plan and byte validation | engine-model, wire |
| strategy-engine | Android public quick scope, signatures v26 and rules v4 | engine-model |
| formatter-engine | Public summary and authorized local projections | engine-model |
| evaluation-service | Java 17 platform profiles, admission and deferred evaluation into a bounded business response | wire, admission, strategy-engine, formatter-engine |
| session-host | Java 17 simulated authority, profile selection, expiry, replay and revocation | evaluation-service |

The host creates an authenticated context outside the message. The authority is in-memory, for one principal and product, with 64 live sessions and a 10 second limit. Access is checked before replay. Each call uses an immutable authorized plan and original bytes. Cancellation only ends the local wait. Consumers must keep callbacks short, honor remaining time and close the client. No durable deduplication is provided.

### Dispatch and evaluation

The host registers immutable `EvaluationProfile` instances keyed by the complete platform context (OS, runtime and SDK build) and scenario. The default is `AndroidQuickEvaluation.profile()` for v26 L1. A profile owns its plan and admission logic. The host rejects unknown scopes and duplicate registrations. Client input cannot register code or select an output template.

1. Open a session with a validated request and a trusted principal. Each issued grant retains its profile. Publishing a replacement list affects new sessions. Explicit revocation also invalidates pending work and cached responses for the revoked revision.
2. The Android L1 test adapter matches the authorized items by capability and checks each implementation, source and schema against `AndroidQuickV1`. Choose either `DeviceCollector.collect` for a bounded envelope or `collectRequest` for a complete submission. Each instance may collect once. Retain the original submission only for retries within the session.
3. The host calls `Admission.prepare` before claiming the original bytes. Only the owner calls `Prepared.evaluate`. The Android profile composes the Java strategy and business formatter. The host validates the response and rechecks expiry and revocation before commit. Business actions remain outside the evaluator.

The Java host modules are excluded from all APKs. `PilotSessionTest` uses the desktop JVM to connect the Android projection with the Java host through a simulated lost reply. It uses synthetic C1/C3 readings. Real-device checks keep all observations local.

### Reproducible checks

```sh
(cd protocol && shasum -a 256 -c v1-pilot.sha256)
./gradlew -p protocol :wire:generateProto :schema-check:test verifyIsolation
./gradlew -p protocol :strategy-engine:build :formatter-engine:build
./gradlew -p protocol :admission:test :collector-runtime:test :evaluation-service:build :session-host:test
./gradlew -PDA_PILOT=true :app:testDebugUnitTest --tests '*PilotSessionTest*'
./gradlew -PDA_PILOT=true -PDA_LOCAL_APP_LISTS=false :app:testDebugUnitTest --tests '*Pilot*' :app:assembleDebug :app:assembleDebugAndroidTest :collector-sdk:assembleDebug :collector-sdk:testDebugUnitTest :collector-sdk:lintDebug :pilot-collector:assembleDebug :pilot-collector:assembleDebugAndroidTest
python3 -B scripts/check_pilot_apks.py
```

- `PilotSdkDeviceTest` exercises the public SDK entry point on Android. The app's comparison tests compile the same Kotlin sources for access to internal projections. The separate Java consumer in `pilot-collector` compiles against the library, with no exported components or network permission. The original application and full signature database are outside that APK.
- `OfflineExampleTest` runs an in-process evaluation and a lost-response retry. `StrategyConsumerTest` and `FormatterConsumerTest` exercise the two isolated Java consumers. `TraceTest` covers audience restrictions. The legacy JSON comparison runs only on synthetic path inputs. Do not recreate paths, property values, hashes, specialized reports or history from the summary.
- `InteropTest` shares request and response fixtures across desktop Java and Android ART. The Android adapter uses Kotlin and generated Java Lite. The optional C experiment encodes a restricted PathBatch subset, only for comparison. It has no response decoder. The iOS, HarmonyOS, browser and WebView cases in `PlatformFixtureTest` are simulated registrations. They do not establish support for native clients, new production registry entries or cross-platform scoring.
- `PilotTimingTest` and `scripts/pilot_timing.py` measure installed public debug builds on a selected physical device. Do not infer production performance from synthetic workloads. The pilot has not met the quick-scan latency budget.

### Standalone debug SDK and Java 17 service libraries

Run `bash scripts/verify_pilot_distribution.sh` from the repository root with JDK 17 and the Android toolchain. Pass `--offline` when Gradle dependencies and tools are already cached. The script generates two local Maven repositories under `build/pilot-distribution/`. It never publishes to a global cache or remote repository.

| Archive | Single Gradle dependency | Project dependencies in the archive |
| --- | --- | --- |
| `detectany-android-debug-1.0.0-pilot.zip` | `debugImplementation("com.detectany:collector-sdk:1.0.0-pilot")` | native-platform, collector-runtime, wire |
| `detectany-java17-1.0.0-pilot.zip` | `implementation("com.detectany:session-host:1.0.0-pilot")` | evaluation-service, admission, engine-model, strategy-engine, formatter-engine, wire |

For a local trial, unpack the appropriate ZIP in its own directory. Use that directory as the Maven root. Reserve the group `com.detectany` for this repository with Gradle `exclusiveContent`, as in `tools/pilot-binaries/settings.gradle.kts` and `tools/pilot-binaries/host/build.gradle.kts`. The repositories contain only project components. Resolve Protobuf Java Lite 4.33.5 on both sides and Kotlin stdlib 2.0.21 on Android from your normal dependency sources. The host application must generate its own `assets/guard-v1.bin` using the root build's signing and DEX baseline task. No device targets or signing material are bundled in the SDK.

`python3 -B scripts/pilot_distribution.py verify` checks both local archives, including the dependency graph, SHA256SUMS and identical wire artifacts. These checks catch build mistakes and corruption. Obtain the archives through a trusted channel because the manifests are unsigned.

The verification script prints a fresh consumer directory. It builds the Android sample there and launches a separate Java process from the installed host distribution. Neither build includes producer projects. `BinarySessionTest` runs the SDK on a host JVM with synthetic readers. The child runs one in-memory session, using a fixed test principal and clock. It passes 64 bytes of random session binding data to the parent test before the session response. Each Protobuf frame uses a four-byte big-endian length and a limit of 18,432 bytes. This fixture opens no network socket and provides no production authentication. Never route device observations through it. The separate Android instrumentation test runs readers on device and returns only aggregate measurements.

Omit both pilot flags for the default application. The debug archives and temporary consumers are disposable build outputs.

### Independent backend compatibility

Shark owns the Java backend. The Java modules in this checkout remain the
offline comparison baseline. Android builds and CI do not require a Shark
checkout. Keep the shared wire contract in sync and use the same JDK when
comparing compiled protocol artifacts.

Build the backend in its own checkout, then pass its trusted ZIP explicitly.
For a local checkout under `shark/` run these commands from Detect-Any.

```sh
(cd shark && ./gradlew clean build backendRepository)
bash scripts/verify_pilot_distribution.sh --backend shark/build/distributions/shark-java17-1.0.0-pilot.zip
```

This path builds only the Android side and its wire and runtime dependencies
from local sources. It verifies repository contents, dependency scopes and
byte equality of the wire JAR and POM before running synthetic client/server
tests in separate processes. A missing backend or incompatible contract fails
the check. Each run retains both input archives and SHA256SUMS in a new
`build/pilot-distribution/consumer-*/archives/` directory. Keep these digests
with the device APK digests. Version labels alone cannot identify a build.
Real device observations stay on the device.

### Opt-in HTTP integration

For a local HTTP run with the same isolated consumer, build Shark first and
pass its separate adapter JAR in addition to the Java archive.

```sh
(cd shark && ./gradlew backendRepository :http-service:installDist :http-service:httpTest)
bash scripts/verify_pilot_distribution.sh \
    --backend shark/build/distributions/shark-java17-1.0.0-pilot.zip \
    --http-service shark/http-service/build/libs/http-service-1.0.0-pilot.jar
```

The test JVM launches a separate Shark process, bootstraps a random secret
over private pipes and exchanges Protobuf requests over IPv4 loopback.
The quick test sends a synthetic path block. The full test uses the Android
SDK AAR with synthetic readers. The client checks the local plan, request ID
and grant time before use. A disconnect fails the request. Neither APK gains
an HTTP client or network permission. The test does not transmit device
observations or benchmark a remote deployment. Without `--http-service`
the original pipe-only tests run and the service JAR stays out of the host.

### Android quick SDK

With `DA_PILOT=true`, use `implementation(project(":collector-sdk"))` in an in-tree debug consumer. External debug consumers can use the standalone Maven repository above. Keep the dependency graph for the native bridge, runtime and Java Lite messages when consuming the thin Android archive (AAR). No release artifact is published. See `pilot-collector/src/main/java/com/detectany/pilot/collector/QuickScan.java`.

1. Keep one `QuickCollectorSdk` per trusted local snapshot. Supply the four ordered paths, 17 ordered keys and single condition from the approved v26 quick plan. The constructor copies the lists and rejects a changed table with `IllegalArgumentException`. The local fingerprint checks consistency only. The host must authenticate the configuration and retire an incompatible snapshot.
2. Call `collect(requestId, authorized, response, nowMs)` on a worker thread with a 16-byte request ID, independently authenticated grant, uncompressed binary session response and trusted nondecreasing time in milliseconds. Never derive the trusted grant from the incoming frame. Only `OK` returns an immutable binary `EvaluationRequest`. Keep those bytes for retries. The SDK performs no transport.
3. The instance accepts two concurrent callers and retains up to 64 unexpired scan IDs. Failed reads consume their scan ID. `REJECTED`, `DUPLICATE`, `BUSY`, `CLOSED`, `TIMEOUT`, `CANCELLED` and `UNAVAILABLE` carry no payload or risk decision. Close the instance when done. The service remains responsible for replay protection across instances and process restarts.

### L1 and L2 collection in the application

Build the opt-in Debug application and its matching test APK from the repository root.

```sh
./gradlew -PDA_PILOT=true -PDA_APP_SDK=true :app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest :app:lintDebug :app:verify16kAlignment
python3 -B scripts/check_pilot_apks.py --app-sdk
```

On a selected test device, install both Debug APKs. Choose **L1 Collect** or **L2 Collect** and tap **Start Scan**. For automated verification, keep the device awake with the home screen accessible and run the following command.

```sh
adb -s "${SERIAL}" shell am instrument -w -e class com.detectany.app.AppSdkRouteTest com.detectany.app.test/androidx.test.runner.AndroidJUnitRunner
```

The controller takes an immutable snapshot of the configured routes. L1 and L2 call `QuickCollectorSdk` and `FullCollectorSdk` respectively on a worker. Each SDK instance is initialized on first use. Each SDK creates a fresh single-use context for each call. L1 uses the same ordered `AndroidQuickV1.ITEMS` as the Java evaluation profile. `QuickCollectorSdk.v26` expands the four public property targets to the 17 keys of the original constructor and checks the same target digest. L2 explicitly selects `collectLocalWithAreaCoverage()` and the 13 slots in `AndroidLocalV3.ITEMS`. It accepts no external grant or scan trigger. The private list generator and legacy launch review are inactive for this build. Offline profile 2601 checks the bundled v26 system CA profiles and uses the resumed activity for display and scalar touch observations. The last pause clears the input window. Both application and remote desktop target lists are explicitly unconfigured in this public build. A host can provide approved targets in a separate offline profile. No active endpoint callback is attached. Individual readings may be restricted even if all blocks carry data.

The screen identifies the completed tier even after a different tier is selected. It displays blocks with data over planned blocks, request bytes and time inside `collect` (whole milliseconds). A partial L1 block with decodable rows counts as a block with data. Missing readings do not imply a clean result. Setup, grant construction, post-collection validation and server work are excluded. These measurements do not establish the product latency budget. The request stays in local memory and only the aggregate receipt is retained. Neither collection route produces a risk rating, history entry, report or export. A failed collection does not start a legacy scan. The next ordinary scan starts a fresh comparison chain.

L3 still uses the local engine and report modules, so both remain packaged. The local adapter in `app/src/main/kotlin/com/detectany/app/ui/LocalReports.kt` handles presentation, comparison, the last five reports and JSON export. This build replaces the white-box test source set to avoid duplicate SDK classes. Omit `DA_APP_SDK` to run the original pilot comparison tests. Omit both flags and rebuild both APKs to restore the default application. Verify with `python3 -B scripts/check_pilot_apks.py --off`.

### Android L2 SDK

`pilot-collector/src/main/java/com/detectany/pilot/collector/FullScan.java` is a Java consumer of the same debug library. It runs without the app, detection engine, signature database, rules, strategy or report modules. The host owns the trusted target table and the binding from configuration number to that exact table. Never populate either from a peer's request.

```java
try (FullScan scan = new FullScan(configuration, paths, sockets, properties)) {
    FullCollectorSdk.Result result = scan.collect(requestId, authenticatedGrant, responseBytes, nowMs);
    if (result.getStatus() == FullCollectorSdk.Status.OK) {
        ByteString request = result.getRequest();
        // Keep these exact bytes for retries within the session.
    }
}
```

Keep the instance for the lifetime of the configuration. The clock, authentication and concurrency requirements match the quick SDK. The deadline runs from the grant's issue time. The SDK checks the entire Android L2 plan and consumes the scan ID before dispatch. Replay protection within the instance survives a failed read. Closing prevents further submissions. A blocked native call may finish later. No transport runs inside the SDK.

- `AndroidFullReaders.v26` copies and verifies the public v26 table in order, including 33 paths, six local endpoint names and five property prefix/condition pairs. The three built-in readers use the existing guarded native APIs and the target SDK 35 platform gate. They never open a network connection. The SDK accepts no local app list under this profile.
- Use `new FullScan(configuration, paths, sockets, properties, context, targets)` for five readers. The underlying `AndroidFullReaders.v26WithMountMemory` retains the application context. `MountMemoryTargets` copies and verifies the ordered mount provider, legacy and registration names, backing and fragment tables, engine and bridge roles, and device baselines. See `data/signature/src/fixtures/kotlin/com/detectany/fixtures/PublicReaderTable.kt` for test inputs. Ship a trusted local table separately.
- The five-, seven- and nine-reader factories accept an optional `MountMemoryTargets.CertificateReader`. A trusted host matches the system certificate store locally and returns completeness plus ascending, unique profile slots numbered 1 through 6. An absent reader leaves C2 at `CA_INCOMPLETE`. The Java example omits this callback.
- C6 reads the loader list before the current process maps. When required, the pilot JNI C reader streams the current process smaps with limits of 16 MiB, 8 KiB per line and 1,024 target starts. Only a count is returned. A read failure or overflow invalidates the slot. Neither raw mappings nor addresses enter the request.
- Use `new FullScan(configuration, paths, sockets, properties, context, targets, behavior)` to add C7 and C8. `AndroidFullReaders.v26WithCodeBehavior` verifies the local `BehaviorTargets` profile at construction. Supply the fixed v26 protocol parameters, descriptor marker, control, ordered labels and comparison paths from the trusted host. Never construct targets from the session response. See `FullScanDeviceTest` for the test-only binding.
- C7 selects the current ABI from the host APK and verifies a reference entry against the loaded library. A missing reference produces `CODESTATE_UNLOCATED`. Failed reads and overflow do not produce partial import tables. C8 uses the existing ABI and system call guards and reports only bounded relations. A missing control leaves the label list empty. Neither reader emits addresses, code bytes, file names, labels, protocol parameters or diagnostic strings.
- `AndroidFullReaders.v26Offline` adds C5 and C9. **Keep the entire request in local test memory.** Anyone with the ordered application table can relate the C5 vector to individual apps. Do not log, persist, retry over a transport or forward the request. The Java overload accepts `LocalAppTargets` and `InstrumentTargets` after the seven-reader arguments.
- Bind the ordered local app snapshot to a distinct configuration number on both sides. The SDK accepts up to 64 targets with up to 16 candidate names, certificate digests and content markers each. Names are limited to 255 characters, SHA-256 digests to 64 hex digits and single-byte markers to 512 characters. The shared content-read budget is 128 MiB per scan. An empty table performs no queries and emits `UNCONFIGURED`. Only the first visible candidate is considered. A denied package query fails that slot. Missing visibility cannot establish absence.
- The standalone C9 reader checks only its own process. The host supplies the fixed v26 mapping and thread tables. The optional `InstrumentTargets.EndpointReader` is a local host operation with no address or port in the wire data. It requires the host's existing `INTERNET` permission. A missing callback, denied permission, busy worker or timeout records `UNAVAILABLE` with no transport. There is one active callback per process, no queue and at most 300 ms of waiting within the overall deadline. A late result is discarded.
- To run eleven readers, pass `AndroidFullReaders.platform(context, virtualTargets, serviceTargets)` as the last argument to the offline Java `FullScan` overload or as `additional` to `v26Offline`. This uses the existing registry. The earlier three-, five-, seven- and nine-reader entry points remain available. Keep the same offline-only handling for this request.
- C10 verifies the ordered `VirtualTargets` table before reading any of its hardware paths. The SDK uses current-profile flags gated by Android version, checks only its own package and control group, and emits relationships. A sensor window waits at most 300 ms, stops at 24 samples or after at least 16 spanning 120 ms, and discards results under 100 ms. Only count, span and constancy enter the frame. Renderer absence is distinct from a renderer with no matching patterns.
- C11 binds `LocalServiceTargets` to the same local configuration number as C5. The host can supply up to 256 entries of 1–255 characters in each of the package, component and exclusion sets. The empty profile uses system-app flags where available. At most 64 enabled service rows can be represented. Local package and suffix groups refer to their first position in this scan. Missing metadata preserves the enabled row. No package identifiers or component names enter the request.
- C11 reads network state only when the host already holds `ACCESS_NETWORK_STATE`. Without it the VPN field remains unknown, network coverage is incomplete and independent settings remain usable. No permission, network connection, proxy download or routing change is added. C10 and C11 each use the existing 512-byte sample limit.
- To include C12, create a `ScreenSession(configuration, marker, packages)` from trusted local inputs, then merge `AndroidFullReaders.screen(context, session)` with the two platform readers in the same registry. The sample marker lives in the test fixture `publicScreenSession`. The SDK validates the fixed marker and copies at most 256 ordered local package names. The configuration must match the grant. Never derive these values from the request. Keep the twelve-reader request in offline test memory.
- C12 exports only categorical readings and counts, capped at 512 bytes. Package visibility follows the host. At most 64 visible matches contribute service states in local order. Additional matches or a denied package query leave this channel unavailable, with no partial list. The reader checks secure settings once when matches exist. Missing, denied or oversized settings (over 65,536 characters) leave service status unknown. It never sends names, identifiers, coordinates or event data.
- Collection does not install listeners. For optional host input, call `session.resume(activity)` and `session.pause(activity)` on the main thread from the matching lifecycle methods. Forward touch events to `session.onMotionEvent(activity, event)` before recycling. The last pause clears the session window (200 events, 60 seconds). Without this integration touch observation is unavailable. The display and route check waits at most 100 ms on the worker. Run collection off the main thread.
- Optional display history and recording visibility are process-wide. A host can call `session.installDisplayHistory(application)` on the main thread before the first activity starts and close its handle there. The foreground window counts up to 128 events over 60 seconds. It reports waiting until an activity starts and drops counts on overflow. Call `session.registerRecording(activity, executor)` at start and close its handle at stop, even if registration failed. It returns null below API 35. On supported systems a missing host permission leaves the failed subscription unavailable. This observes visibility only. The SDK requests no permissions and never starts a recording.
- To run the current Android L2 plan, merge `AndroidFullReaders.guard(context)` into the same local registry. Pass the merged map to `FullScan` or `v26Offline`. This adds GUARD alongside C1–C12. The transport and scheduler still use the plan's item identities. The separate attestation flow is outside this plan.
- The host application owns its reference. The root Gradle script generates and checks a separate `assets/guard-v1.bin` for each signed app and Java sample variant. The library ships no baseline. Use the target APK's signing certificate and base DEX inputs, never another APK's asset or values sampled at runtime. JNI decodes the existing 36-byte representation and compares the local values. The DEX check uses sorted ZIP entry CRCs with duplicates retained. This local comparison cannot establish remote trust.
- GUARD sends only the version, signer relation, DEX relation and tracer visibility. A missing asset yields `NOT_CONFIGURED` in both relations. Unreadable or incorrectly sized assets yield `UNAVAILABLE`. No signer or DEX measurement is used to fill in a missing reference. Tracer read failure remains `UNKNOWN`. Java counts the source as limited unless both comparisons and tracer visibility were observed. An independent mismatch still contributes its original evidence. These states are distinct from an unregistered GUARD reader, which produces a gap with no sample.
- The optional local `additional` map registers a `FullCollectorSdk.Reader` per additional slot. It cannot replace a built-in reader. A trusted host providing its own entire registry can use `FullCollectorSdk(configuration, readers)`. Readers must be thread-safe, must capture fresh facts and may only return a bounded sample for their source. The mount and posture readers can include local equivalence groups. The server must validate the facts against its own profile.
- `OK` means a request was produced. Without additional readers, `v26` leaves ten sources explicitly `NOT_CONFIGURED`, `v26WithMountMemory` leaves eight, `v26WithCodeBehavior` leaves six and `v26Offline` leaves four. Adding the two platform readers leaves screen and guard unconfigured. Adding C12 leaves only guard unconfigured. These gaps still count toward coverage. Registering all readers can remove source gaps while platform limits remain. Whole-reader permission denial and failed reads have separate empty blocks. With no successful readers the SDK returns `UNAVAILABLE`. The caller must never infer a clean scan from these states. Only the independent service evaluates the request.
- Run `FullScanDeviceTest` in the separate `com.detectany.pilot.collector.test` instrumentation package. It exercises the full plan using the sample's own package for C5 and C12, verifies its packaged baseline and tests network and recording permission boundaries. The test package supplies the v26 inputs. `PilotFullSdkDeviceTest` exercises all seven configurations, Java admission and business summary formatting in the application test harness, including the local certificate matcher for C2. `PilotFullDeviceTest` instead compares all registered sources using previously captured same-round facts and requires byte equality before scoring. Its timings cover replay and do not measure independent acquisition.

### Offline C2 comparison

`wire/src/main/proto/mount_trial.proto` defines a separate local sample for two Android L2 rules. The Android L2 pilot embeds mount observations in its existing profile. The sample has no standalone v1 registry entry, session or network transport. Keep it out of production requests. The companion policy is `wire/src/main/resources/detectany/mount-trial.fields`.

The observer uses the original collector's first mount view and registration lookup. It exports the view state, a count only for complete nonempty views of up to 65,535 rows, and the state of one approved registration target. The trial version is 1. No model, threshold, raw table, device number, target text, exception text or risk result enters the sample. `MountAdmission.validate` accepts at most 32 bytes and checks field presence, uniqueness, ranges and state consistency before evaluation.

The host binds a trusted signature identity and optional same-model minimum. `MountStrategy.evaluate` returns ordered matches for these two rules only. Keep the admitted coverage alongside the matches. An unavailable registration list contributes no registration evidence and must remain distinguishable from a readable list with no match. A partial mount view cannot trigger the count rule.

The separate `MountRound` version 2 entry point wraps that same sample and adds three comparisons. It is restricted to offline tests. The host provides an immutable `MountRoundFacts.Profile` to `MountAdmission.validateRound(bytes, profile)` and passes the result to `MountStrategy.evaluateRound`. The extended limit is 96 bytes. The nested sample and its original entry point retain the 32-byte limit.

| Source | Binding and coverage |
| --- | --- |
| Device numbers | Up to four comparisons in the trusted baseline's key order. The device checks the ordered snapshot before exposing the result. A skipped view carries no device comparisons. Missing reads do not indicate a difference. |
| Visible partition types | One-based slots for root, data, system, vendor and product, in original observation order. Duplicate slots are invalid. A partial view cannot supply partition comparisons. Unsupported types and unreadable results are distinct. |
| System CA certificates | Up to six one-based slots in increasing order within the sorted approved profile names. A partial scan retains confirmed matches. An unconfigured scan cannot supply matches. A profile match alone does not establish traffic interception. |

The trial carries no raw device numbers, filesystem type codes, certificates, aliases or profile names. A receiver cannot infer the correct table from the bytes. Bind the approved snapshot separately and discard comparisons when it changes. This trial does not implement a remote trust or replay protocol.

Run `./gradlew -p protocol :schema-check:test :admission:test :strategy-engine:test` and `./gradlew -PDA_PILOT=true :app:testDebugUnitTest --tests '*PilotMount*'`. On the two physical baseline devices, run `PilotMountDeviceTest` for actual L2 coverage and `PilotMountFixtureTest` separately for synthetic readable and restricted sources. The fixture does not establish real registration visibility.

### Complete C2 layout comparison

The offline `MountLayout` version 3 entry point wraps one version 2 round. It accepts at most 1,024 bytes, 64 overlay rows, 16 compiler candidates and 64 observations per residual counter. An oversized observation disables full comparison for that scan. The original collector continues to return its local result. Earlier entry points retain their original size and field limits.

`MountAdmission.validateLayout` binds the approved compiler slots, provider names and round profile. `MountStrategy.evaluateLayout` merges the layout rules with the earlier rules in collector order. It preserves the distinction between a weak trace, a backing directory and corroborated writable storage. A false native confirmation means no confirmation was obtained. It does not prove absence.

Each overlay match carries a one-based index into this scan's overlay rows, including suppressed rows. Only the local verifier resolves the legacy rule suffix. No mount path or path hash crosses the boundary. The comparison checks every C2 finding and every root evidence index for the bundled v26 L2 configuration. It does not reproduce the local report text or score the device.

Run `./gradlew -PDA_PILOT=true :app:testDebugUnitTest --tests '*PilotLayoutFixtureTest*'`. Use `PilotMountDeviceTest` for the actual full L2 comparison and `PilotLayoutFixtureTest` for the synthetic cases. Neither enables a production transport or adds a C2 command to the quick SDK.

### C4 endpoint comparison

The offline `EndpointSample` v1 message uses the bundled v26 target order. A trusted host supplies the ordered targets and whether table access is allowed. The profile number alone cannot authenticate this binding. The byte limit is 144, with up to 32 table relations and 32 file states. No endpoint names, paths, raw table rows, error text or grades are encoded.

The existing platform gate still controls table access. A successful read yields one relation per target, using the first matching row. A restricted or failed read yields no relations. File observations use the existing JNI metadata call, ordered by the file subset of the profile. Inaccessible files remain distinct from missing files.

`EndpointAdmission.validate` checks the frame and profile before `EndpointStrategy.evaluate` emits table matches followed by independent file matches. Both sources can report the same target. Table restrictions and read failures retain separate coverage reasons. File uncertainty is counted separately. The engine's elapsed time stays local.

Run `./gradlew -PDA_PILOT=true :app:testDebugUnitTest --tests '*PilotEndpointFixtureTest*'` for synthetic comparisons. Run `PilotEndpointDeviceTest` for a full L2 comparison with the effective signature snapshot. The comparison does not enable remote evaluation or change scoring.

### C5 local application-list comparison

The offline `AppSample` v1 message holds a state and at most 64 ordered relations within 144 bytes. The local trial binds one snapshot of the approved targets before collection and checks it again before encoding. The public signature database cannot supply these targets. The message contains no package identifiers, paths, certificate bytes, content markers, grades or error strings. **Keep the vector in test memory.** Its order is sensitive to anyone with the list. It is neither anonymous nor authenticated for transport.

No configuration, a completed pass and a failed pass are distinct. A failed pass discards partial results. The first visible candidate is considered. An unobserved candidate may be hidden by platform visibility rules. A configured certificate takes precedence over content. Unconfirmed content includes unreadable files.

`AppAdmission.validate` checks the trusted profile and relation types. `AppStrategy.evaluate` returns display-only evidence in target order. A verified match is capped at grade B and never exceeds its configured grade. Name-only and unconfirmed content matches are grade C. Missing or mismatched required certificates yield no match. The comparison does not contribute to scoring.

Run `./gradlew -PDA_PILOT=true :app:testDebugUnitTest --tests '*PilotAppFixtureTest*'` for synthetic inputs. Run `PilotAppDeviceTest` against a full L2 scan with and without the local debug list. To exclude the list, build both APKs with `-PDA_LOCAL_APP_LISTS=false`.

### C6 memory comparison

The offline `MemorySample` v1 entry point reuses the L2 snapshot. The loader list is read before maps, with the original JNI parser and conditional smaps read. Each retained label describes both comparisons on the same mapping. Backing and fragment values are ordered by mapping, with zero for no relation, one for the general case and two for the specific attribution. The source template is version 1. A positive root reference can be compared only within this scan. Zero means unresolved.

The frame allows 1,024 bytes, 16,384 total mappings, 1,024 loader rows, up to 64 related labels and 64 source records. Each count of dirty executable runtime segments, descriptor prefix matches and uncovered loader rows is capped at 64. An overflow skips the offline comparison without truncating local results. The message omits addresses, names, paths, hashes and diagnostic text.

`MemoryAdmission.validate` checks the frame, counts and visibility constraints. `MemoryStrategy.evaluate` preserves the original evidence order. Failed collection has no partial matches. Unavailable visibility allows independent evidence but cannot establish invisibility. Hosting requires an unambiguous local anchor plus a distinct engine installation with a matching bridge. The comparison covers findings and collection status, excluding local diagnostic details and aggregate scoring.

Use `PilotMemoryFixtureTest` for synthetic comparisons and `PilotMemoryDeviceTest` for an actual L2 snapshot with source review enabled.

### C7, C8 and C9 runtime comparisons

`runtime_trial.proto` defines three separate, offline-only v1 frames. Each frame is limited to 512 bytes. `RuntimeAdmission` checks the closed field tables, cardinalities and cross-field constraints before the independent Java `RuntimeStrategy` processes the facts. The Android verifier binds one effective configuration and one L2 scan. No runtime frame is registered with the quick SDK or a transport.

| Frame | Local observation | Comparison boundary |
| --- | --- | --- |
| `IntegritySample` | Reference availability, five ordered entry comparisons and up to 64 import slots from six approved symbols | Repeated slots retain their order. A short entry comparison prevents full replay. Symbol names, bytes and addresses remain local. |
| `BehaviorSample` | Process ABI class, channel state, up to 32 descriptor relations, guarded reply class, control comparisons and native bridge state | The bundled v26 profile is required. Java selects root evidence positions. Native parameters, raw results, binding digests and diagnostic text remain local. |
| `InstrumentSample` | Six coverage states, up to 64 matching mapping rows, two thread views, anonymous executable totals and confirmed transport type | A row mask preserves keyword overlap. External mapping references use zero for none, one for independent and two through eight for ordered keyword slots. Thread names, paths, ports and conversations remain local. |

The first successful process map snapshot is reused. A failed initial read can recover on a later view without changing the earlier coverage state. Anonymous region counts are limited to 16,384 and bytes to 2,147,483,647. Overflow skips the comparison without truncating local findings. The original endpoint timing budget and connection sequence are unchanged.

Run `PilotRuntimeFixtureTest` for synthetic cases and `PilotRuntimeDeviceTest` for all three collectors in one actual L2 round. The verifier checks findings, status, local rule suffixes, root positions and shared mapping origins. These tests do not authenticate a remote device, evaluate a final score or reproduce local report text.

### Platform, guard and synthetic proof comparisons

`platform_trial.proto` adds five independently admitted v1 frames, each limited to 512 bytes. `PlatformAdmission` enforces explicit field presence, budgets and relations. `PlatformStrategy` runs in plain Java. None of these input types is registered for transport or remote trust. The Android trial reads the existing L2 observations once and checks the ordered rule IDs, grades, categories, attribution and collector status. Application and package suffixes are resolved locally by position.

| Frame | Input and policy boundary |
| --- | --- |
| `VirtualSample` | Build, hardware and renderer positions use the Android v1 tables. Repeated hardware matches retain their multiplicity. Missing sensor access, absent sensors and a constant sample window are distinct. Profile type and basis are separate from visible user counts. |
| `PostureSample` | VPN and proxy sources, up to 64 enabled service relations, instrumentation sources, modem counts, battery and regional comparisons. Capability bits do not raise the grade. Unknown battery levels use zero in the offset field. |
| `ScreenSample` | Recording, route, input, display and endpoint states, up to 64 local application relations, and aggregate counters. The original 60-second windows cap touch samples at 200 and display events at 128. Debug and display history cannot supply direct evidence. |
| `GuardSample` | Only local baseline comparisons and tracer visibility. No PID, digest or signature. Guard observations cannot complete a missing collector. |
| `SyntheticProofSample` | Test-only fictional execution states, revocation source, freshness, scope and cross-check relations. No challenge, certificates, real attestation adapter or L3 execution. A timeout, empty return, exception or unsupported capability has a distinct reason and no risk match. The legacy timeout finding and its R106 score remain confined to the original path. |

Run `PilotPlatformDeviceTest` for the shared L2 round and `PilotPlatformFixtureTest` for guard privacy, ordering and synthetic proof cases. Overflow rejects comparison and leaves the original scan intact. This trial does not evaluate the combined score or export a new report.

### Combined Android L2 decision

`FullTrial` uses the application test source set and a single L2 scan. It requires the approved v26 database and v4 rule table. The projection reuses the existing native calls and collector reads. It never uses the old verdict or the old findings to populate the Java inputs. The original application remains responsible for its displayed report.

- `FullPaths` carries one checked state per target (up to 256). The local profile determines module directories, executable checks and package-only targets. `FullProperties` covers up to 64 configured predicates, six paired comparisons, the selected boot relation, build flags and up to 64 anomalous area observations. Neither message contains raw names. Both are bounded by the 512-byte platform trial policy. A missing, incompatible or oversized capture stops comparison.
- `FullStrategy` is a single-use, single-threaded Java evaluator for this Android profile. Each logical source has its own reference namespace. Source order is independent of completion order. Duplicates close the round. Missing sources prevent complete coverage. Installation-only evidence stays outside the risk trace. Same-mapping corroboration remains visible and earns no second weight. Named certificate evidence suppresses the generic mount weight. The historical shared mount group is split for attribution after scoring.
- `SummaryFormatter` projects the authorized score, conclusion, coverage, rating and ordered codes. `TraceFormatter` requires a matching scan and explicit reference access. Each L2 reference points to a normalized observation in the current source, with separate positions for repeated matches. A score below 40 with reduced coverage has no low-risk rating. No usable risk input produces no score.
- `PilotRuleParityTest` checks the full bundled rule table and report code mapping. `PilotFullDeviceTest` compares the decision, domain totals, coverage, rating, risk code order and evidence indices against the local report. Run with both values of `DA_LOCAL_APP_LISTS` and `DA_PILOT=true`.

### Offline L2 session

Register `AndroidFullEvaluation.profile(configuration)` explicitly alongside the quick profile in the Java 17 host. Android scenario 2 uses plan 2, registry 2 and the existing v1 request and business response. A trusted configuration number identifies one exact set of target tables, ordering, gates and baselines. The host must supply these independently. The Android profile currently includes C1 through C12 and SelfGuard. The shared transport has no fixed collector count.

- Construct `FullRequest` with the authorized grant before the scan. Add each typed snapshot once, then call `finish` before the deadline. Every `BoundSample` carries the scan and item IDs. Overlay and service equivalence references point directly to the first matching row in this scan. The frame omits private names. A duplicate or failed write closes the builder.
- `FullIngress` checks the envelope against the session and restores plan order. An invalid or repeated item loses all its contributions. Unplanned or missing items prevent complete coverage. An independent valid finding can still contribute. Coverage within each snapshot comes from admitted observations.
- Limits are 18 KiB per request, 16 KiB per envelope, 32 blocks, 2 KiB per wrapper and at most 1 KiB per sample. More restrictive source limits still apply. The receiver reserves one field and four decoded bytes per eligible payload byte against the remaining 4,096-field and 64 KiB aggregate budgets before decoding nested data. This conservative reservation can reject a structurally valid large request. Binding and budget errors at the envelope level reject the submission before it claims the session.
- `BusinessResponse` returns the authorized summary only. Missing required proof, no usable input or more than 16 public codes suppresses the entire risk section. The local trace comparison stays separate. A session binding cannot prove that client facts are true.

Run `./gradlew -p protocol clean build verifyIsolation` for the standalone host and synthetic `FullSessionTest`. On Android, `PilotFullDeviceTest` creates a local grant and uses the same portable admission and scoring code in test memory. It reports request bytes, validation time and scoring time including the summary in microseconds. These exclude collection, transport, audit formatting and report comparison. Real samples stay on the device. The host timing covers synthetic `submit` only. Remote authentication, a released L2 SDK, real proofs, UI text and production latency approval remain outside this trial.

### Device timing

Run `python3 -B scripts/pilot_timing.py <serial>` with the public list disabled and both update settings empty. Each device runs three pairs of processes per tier and load, with one first scan and five consecutive scans per process. The script reports P50/P95/P99/max in that order. It pairs observations before sorting. The first-scan and warm groups have 3 and 15 observations respectively, so P95 and P99 both equal the maximum. A missing counter makes the group and paired counter unavailable (`NA`).

Queue and execution columns are independent maxima across collectors. The guard runs before dispatch. Preparation includes trace extraction and local session setup. The request length includes its envelope. ART allocation counters cover the process. Thread counts and the lifetime RSS high-water mark are sampled after each scan. Neither measures a per-scan peak. The separate JNI diagnostic counts logical C1/C3 arguments and results using UTF-16 string lengths and fixed-width primitive values. It excludes VM-internal copies. The host loopback sample uses synthetic path rows and no network.

### Scan timing limits

Both timing scripts count a sample as over budget only when it exceeds the applicable limit. For each tier the first sample includes scanner initialization and the full scan in the same fresh process. Full scans include self-protection. Installation and test harness startup are excluded.

| Tier | First sample | Subsequent samples |
| --- | --- | --- |
| L1 | 500 ms for `combined` | 60 ms per `warm` |
| L2 | 2,500 ms for `combined` | 1,500 ms per `warm` |

The `cold` row reports the first scan alone. Count its duration only in `combined`. Timeouts and coverage are recorded once in `cold` or `warm`. A dash in `over` means no absolute limit applies to that row. The shared collector deadline remains 10 seconds. M0 incremental caps and historical results remain unchanged. The emulator smoke test has a separate tolerance.

To turn off the pilot, omit both properties and rebuild the application and test APKs. Run the installed application normally for scanning, history, export and signature updates.

## Optional Android HTTPS transport

Build the separate Android library with `-PDA_PILOT=true`. An Android host
can depend on `:shark-transport` alongside its chosen collector. The standalone
release AAR requires the matching v1 wire library, Protobuf Lite and OkHttp
4.12.0 with its dependencies. The AAR declares no permissions. The host
controls INTERNET access, authorization, data handling and a trusted endpoint.
Do not add the adapter to the pure collector or embed credentials in an APK.

Call on a worker thread with one client per authenticated subject. Use a
fresh request ID and a locally approved plan. Supply a bounded credential
provider that returns the current raw bearer value. Only use this path after
the host has explicitly enabled sending authorized data.

```java
SharkTransport client = new SharkTransport(hostName, port, credentials);
var round = client.open(request, AndroidFullV1.plan(config), AndroidFullV1.ITEMS);
var sample = sdk.collect(round.requestId(), round.grant(), round.authorizationFrame(), round.nowMs());
if (sample.getStatus() == FullCollectorSdk.Status.OK) {
    var result = round.submit(sample.getRequest());
    // Check status, coverage and rating presence before presenting a decision.
}
```

For L1 supply AndroidQuickV1.VERSION and AndroidQuickV1.ITEMS. Keep the
validated authorization frame with its round. Only explicitly retry the
same bytes within the same session. Discard the round on an IOException,
a Contract.Rejection, a credential subject change or an expired grant.
A failure supplies no verdict. Keep the device clock synchronized. A TLS
session response must carry one X-Shark-Time-Ms value. The client can
advance its clock by at most 3000 ms and never moves the device clock back.
Pass round.nowMs() to the SDK. The client limits each call to 5 seconds
and shortens the submit timeout to the remaining grant budget.

### Local verification

Build Shark from its own checkout and select its matching artifacts explicitly.

```bash
(cd shark && ./gradlew --offline backendRepository :http-service:httpTest :http-service:installDist)
./gradlew --offline -PDA_PILOT=true :shark-transport:testDebugUnitTest :shark-transport:lintDebug :shark-transport:assembleRelease --quiet
bash scripts/verify_pilot_distribution.sh --backend shark/build/distributions/shark-java17-1.0.0-pilot.zip --http-service shark/http-service/build/libs/http-service-1.0.0-pilot.jar --https-transport shark-transport/build/outputs/aar/shark-transport-release.aar --offline --quiet
```

The staged consumer uses only synthetic samples in JVM tests. The transport
AAR is a test dependency. Omit both adapter flags to repeat the original
offline path. For a USB test run
`python3 -B scripts/verify_transport_device.py SERIAL CONSUMER_DIRECTORY`
with the staged HTTPS consumer reported by the script and an authorized
physical device. This creates a local key pair, packages the public
certificate only in the separate instrumentation APK, and sets up a temporary
USB reverse mapping. The test has no collector. It uses synthetic L1 input,
opens an L2 grant and checks rejection after credential replacement. The
script removes its mapping and APK on exit. No system certificate is added.
After an interrupted run check the device for com.detectany.transport.test
and inspect adb reverse --list before retrying.

## Local collection with optional delivery

Use `quickSdk.collectLocal()` or `fullSdk.collectLocal()` on a worker thread
with an approved local configuration. Reuse the SDK for that configuration.
Close it when finished. A successful call returns a ByteString containing
only the v1 CollectionEnvelope. Failure returns a status and no envelope.
No server, client secret, network permission or evaluation is needed.

```kotlin
val result = quickSdk.collectLocal()
val envelope = result.envelope
if (envelope != null && hostAllowsDelivery) {
    transport.sendCollection(envelope)
}
```

The call to the optional transport requires an authorized host and an
approved data set. The example application never sends device data. Keep
offline-only readers and app relation vectors local. A receipt is HTTP 204
and supplies no rating. Failures have no automatic retry or deduplication.
Use `envelope.size()` for the actual submission length. The older
`requestBytes` metric includes the internal session wrapper. `collectUs`
excludes local setup, receipt processing and network time. `payloads`
counts blocks with data, including incomplete samples. Use
`CollectionDecoder.decode(envelope.toByteArray(), configuration)` to inspect
individual block states and typed samples in memory without logging them.

For offline profile 2601, the app uses `fullSdk.collectLocalWithAreaCoverage()`
and `CollectionDecoder.localFull(envelope.toByteArray())` together. Keep the
result in memory on this device. Plan version 3 retains the offline app slot
and uses version 2 of the property sample. Unavailable property areas yield
`PARTIAL` with no area rows and keep independent readings. A readable empty
directory has `areasAvailable=true`. An unavailable property list still fails
the block. Neither the legacy decoder nor the online decoder accepts this
plan. The original `fullSdk.collectLocal()` and external grant API retain
their version 1 contract.
