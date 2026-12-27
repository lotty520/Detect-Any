# Android online candidate

This opt-in build currently supports Android L1 only. L2 returns UNSUPPORTED
without collection. No SDK or server is enabled by default. The host supplies
a fixed HTTPS hostname and port, one purpose, current consent and a short-lived
credential scoped to the same subject, purpose and plan as Shark. Only use
approved data and destinations.

```sh
./gradlew --offline -PDA_ONLINE=true onlineRepository :online-sdk:lintRelease
./gradlew --offline -p tools/online-host testDebugUnitTest assembleRelease lintRelease
python3 -B scripts/check_pilot_apks.py --online
```

Resolve com.detectany exclusively from build/online-repository. Depend on
`com.detectany:online-sdk:1.0.0-online-rc1`. The repository includes the
native AAR, collector runtime and wire JAR. Keep this snapshot separate
from pilot artifacts. See tools/online-host for standalone Java and Kotlin
examples. Declare INTERNET in the host. Call only after an explicit action.

```java
OnlineSdk client = new OnlineSdk(host, port, "integrity", consent, tokens, callbacks);
OnlineSdk.CancelHandle handle = client.collectAndSubmit(OnlineSdk.Tier.L1, this::onReceipt);
```

```kotlin
val client = OnlineSdk(host, port, "integrity", consent, tokens, callbacks)
val handle = client.collectAndSubmit(OnlineSdk.Tier.L1) { receipt -> onReceipt(receipt) }
```

Cancel with `handle.cancel()`. Close with `client.close()` when the owning
component stops. Both actions are idempotent. Use a live callback executor.
If the executor rejects dispatch the SDK invokes the callback directly.
Authorization is checked before collecting and before submission. The
credential provider must return promptly. A second simultaneous call gets
BUSY. Each invocation delivers one terminal receipt.

| Delivery | Meaning |
|---|---|
| NOT_SENT | The request body never started. Check the reason before another explicit call. |
| REJECTED | The service refused the request before business processing. |
| UNKNOWN | Delivery cannot be ruled out. Never retry automatically. |
| ACCEPTED | Empty HTTP 204 after policy, formatting and business consumption. |

Coverage counts refer to plan items. A partial item can have usable readings.
Coverage is absent if no admissible frame exists. The five stage durations
are monotonic microseconds and sum to totalUs. collectUs includes overlapping
device reads and projection. encodeUs includes validation and final encoding.
Callback queue time is separate. The local cutoff is 500 ms and the total
cutoff is 5500 ms. The network call gets at most five seconds.

QuickCollectorSdk, FullCollectorSdk, collectLocal, collect, LocalCollection,
SharkTransport.open, Session.submit and sendCollection remain separate
diagnostic APIs. Never use them as fallbacks. Retire the client first when
rolling back, then disable the dedicated listener. Do not share the listener
or bearer scope with a decode-only adapter.

For synthetic host-only TLS tests, build Shark separately and supply its
checkout as `-PDA_SHARK_TEST_DIR=shark` to `:online-sdk:testDebugUnitTest`
with `-PDA_ONLINE=true`. No server component enters the AAR.

The host test also exercises a separate L2 listener with synthetic reader
outputs. Its single-use projection accepts only the 12 registered v2 items
from one round. It rejects app vectors, service relationships, private
screen tables and active endpoint results from the instrumentation reader.
An accepted submission can have partial coverage or NO_DECISION. The public
SDK still stops L2 before collection until real reader binding is verified.

For an explicitly selected USB device, run `./gradlew --offline :http-service:installDist`
in Shark and then `python3 -B scripts/verify_online_device.py <serial>` from
the Android repository root. This installs a temporary test APK, uses two
loopback listeners with a per-run TLS identity and removes the APK and
mappings afterwards. It checks a synthetic L1 reader, the disabled public
L2 call, cross-scope rejection and a separate synthetic L2 submission.
Both business results must match Shark's JSON fixtures exactly once.
This test does not measure device collection or verify the release binary.

## Device-only L2 checks

The Android v26 binding and the online projection can be exercised together
without any HTTP client. The local instrumentation build uses a separate
application ID, targets API 35 and must not request INTERNET. Run from
the repository root with a selected physical device:

```sh
./gradlew --offline -PDA_PILOT=true :collector-sdk:assembleDebugAndroidTest
caffeinate -i python3 -B scripts/verify_local_l2.py "$SERIAL"
```

The test runs two fresh scans and verifies scan identity and all required
items. Each item reports resolved/planned sub-items, fixed gap categories
and reader wall time in microseconds. NA means no payload. A reported 0/N
means a payload was available but none of its N checks could be resolved.
The test also reports aggregate counts, encoded length and local elapsed
microseconds. Reader times can overlap and must not be summed to estimate
scan time. The host checks each round for omissions, duplicates and
inconsistent counts. Run `python3 -B scripts/test_verify_local_l2.py` to
test those checks without a device.
No real frame leaves the test process. The binding between Android readers
and FullRead is currently compiled in the local test only. The public
release constructor does not expose a raw reader or accept a caller-defined
plan. FullAvailability in wire computes coverage for approved sub-items,
independently from Shark's risk decision.

For online L2 item 3, FullProperties version 2 counts five predicates,
six pairs, boot state and property area availability (13 checks). If
directory inspection fails, the reader discards all area rows, sets
areas_available to false and retains the independent readings. An empty
property map still fails the item. The version 1 reader keeps its original
12 checks. Upgrade Shark before enabling version 2 producers. Never retry
a rejected sample as version 1.
