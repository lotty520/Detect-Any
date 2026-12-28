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
`com.detectany:online-sdk:1.0.0-online-rc3`. The repository includes the
native AAR, collector runtime and wire JAR. Keep this snapshot separate
from pilot artifacts. See tools/online-host for standalone Java and Kotlin
examples. Declare INTERNET in the host. Call only after an explicit action.

```java
OnlineSdk client = new OnlineSdk(host, port, "integrity", consent, tokens, callbacks);
OnlineSdk.CancelHandle handle = client.collectAndSubmit(OnlineSdk.Tier.L1, this::onReceipt);
```

```kotlin
val client = OnlineSdk(host, port, "integrity", consent, tokens, callbacks)
val handle = client.collectAndSubmit(OnlineSdk.Tier.L1) { receipt ->
    val result = receipt.result
    when {
        result == null -> onFailure(receipt.delivery, receipt.reason)
        result.decision == OnlineSdk.Decision.NO_DECISION ->
            onUndecided(result.scanId, result.coverage, result.policyCoverage)
        else -> onDecision(result.scanId, result.risk.score, result.risk.conclusive,
            result.risk.rating, result.risk.categories, result.coverage, result.policyCoverage)
    }
}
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
| ACCEPTED | HTTP 200 with a validated `receipt.result` from the current scan. |

Upgrade Shark before the SDK. RC3 posts the same binary envelope to
`/v2/collections` with `X-Summary-Version: 2`. A successful response carries
one compact JSON summary of at most 1024 bytes. The SDK checks the scan ID, tier, version and coverage
counts against the submission before exposing the immutable result. An empty
204, invalid response or mismatched scan yields UNKNOWN with no result.
There is no automatic retry or fallback to v1.

For DECIDED, `result.risk.categories` is a read-only list of
`OnlineSdk.RiskCategory` names in alphabetical order, with one entry per
matched Detect-Any category. An empty list means no category matched the
available evidence. Check coverage and `conclusive` separately. For example,
`{"score":14,"conclusive":false,"categories":["INSTRUMENTATION"]}`
identifies a signal without asserting a conclusive finding. For NO_DECISION,
the whole risk object is absent.

The registry mirrors `Finding.Category` in the Android model. Individual plans
can observe a subset of these categories.

| Area | Registered category names |
|---|---|
| System privileges | ROOT_KERNEL, ROOT_USERSPACE |
| Code and process integrity | HOOK, ZYGISK, REPACKAGED, ANTI_DETECT_PRESENT, INSTRUMENTATION |
| Device environment | ATTESTATION_SPOOF, VIRTUAL_ENV, EMULATOR, DEVICE_SPOOF, SIM_ANOMALY |
| Network, input and sensors | NETWORK_MITM, AUTOMATION, SPEED_HACK, GPS_SPOOF, CAMERA_SPOOF |
| Screen and control | SCREEN_SHARE, REMOTE_CONTROL, OVERLAY_INJECTION |

`result.scanId` is a per-call correlation ID. `result.policyCoverage`
describes decision inputs. `result.coverage` describes collection counts,
including the SDK's local configured and attempted counts. A DECIDED result
can contain score zero, conclusive false or a missing rating (null).
NO_DECISION means risk is absent. Detailed risk codes, policy version and
per-item observations stay on the server. Use the server's business callback
for trusted decisions. Never trust a client-forwarded summary for authorization.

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
SDK still stops L2 before collection. The ordinary-process acceptance host
has its own reader binding and does not enable L2 for SDK consumers.

For an explicitly selected USB device, run `./gradlew --offline :http-service:installDist`
in Shark and then `python3 -B scripts/verify_online_device.py <serial>` from
the Android repository root. This installs a temporary test APK, uses two
loopback listeners with a per-run TLS identity and removes the APK and
mappings afterwards. It checks a synthetic L1 reader, the disabled public
L2 call, cross-scope rejection and a separate synthetic L2 submission.
Both business results must match Shark's JSON fixtures exactly once.
This test does not measure device collection or verify the release binary.

### RC3 binary check

After building the local Maven repository and Shark distribution above,
run `python3 -B scripts/verify_online_device.py <serial> --candidate` on
each approved device. The standalone non-debuggable test APK consumes the
published RC3 AAR. Its test-only trust anchor changes per run. The launcher
checks the candidate hashes before installation. A new binary requires a
review of the R8 names used by CandidateTest and the artifact hashes.

The release optimizer removes reader injection. The test submits two
synthetic frames through the candidate transport and checks the decoded
v2 summaries, the server callbacks and a cross-scope rejection. It separately
checks that public L1 with consent denied and disabled L2 stop before
credential access. No test credentials, trust configuration or fixtures
belong in the production host.

### Synthetic rollback drill

With the original diagnostic app and its matching test APK installed,
run `python3 -B scripts/verify_online_device.py <serial> --rollback`.
The launcher checks the installed APK hashes against the local debug
builds, runs the RC3 synthetic check, removes its host and verifies cleanup
before explicitly testing RC2 with new credentials. Both versions must
refuse calls after close. The current Shark receiver must return a v2
summary with categories to RC3 and a v1 summary without categories to RC2.
RC2 is a compatibility fixture only. Keep the integration disabled if
no approved version meets the current contract. Never switch to a local
report or the receipt-only listener on delivery failure.

### Authorized USB integration checks

The same launcher has two mutually exclusive real-input modes. Each run
requires separate approval for the device, purpose, field set and local
recipient. The default and `--candidate` modes remain synthetic.

- `--local-l1` uses the public RC3 entry point with four approved inputs.
- `--local-l2` uses a separate test APK with v26 readers, plan 2601 and
  the RC3 transport and summary decoder. Public L2 remains disabled.

Each mode defaults to one submission to a temporary Shark listener on
127.0.0.1 via USB. The optional `--benchmark` flag requires explicit
batch approval. It starts 20 processes per device and tier, alternating
idle and one busy thread. Each process runs one cold and ten warm attempts
with a different credential per attempt. Timing points are compiled into
temporary server classes only. Use `python3 -B scripts/online_bench.py`
to summarize the four archived local counter files without collecting again.
For a separate batch pass the directory containing all four files as the
only argument. These local counters are excluded from the public checkout.
Retain only aggregate checks, coverage, sizes and timings.
Discard frames and business results. Never retry a missing receipt
automatically or treat an earlier approval as permission for another run.

### Ordinary-process L2 acceptance

`tools/online-host/plain` is an isolated, non-debuggable test application.
It starts an Activity without a test runner. The operator must separately
authorize both USB devices and a new batch. No command-line flag grants
permission to collect. The batch covers 20 processes per phone with one
first call and ten subsequent calls per process. A stopped batch cannot
be resumed. The production SDK and Shark policy remain unchanged.

Use `python3 -B scripts/plain_acceptance.py` for offline readiness checks.
The checks require the pinned local builds and the approved historical
records listed in `scripts/plain_preflight.py`. Those records are local
to the verification workspace and excluded from Git.

To verify a completed batch without opening a device connection, run
`python3 -B scripts/plain_report.py <reviewed-counters.json> --ledger <accounting.txt>`.
Use the counters and accounting file from the same batch. Exit status 0
means all gates passed for the reported source, 1 means an incomplete or
failed assessment, and 2 means invalid input. Synthetic results cannot
certify a device batch.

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
