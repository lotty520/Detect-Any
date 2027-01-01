# Shark Android SDK

Use the open-source SDK to review consent, collect Android observations and interpret a Shark response. The service runs the risk policy, scoring and hardware attestation checks. The SDK targets a fixed Shark gateway. Building it locally does not register a production app or grant service access.

## Evaluate the SDK locally

Start from the repository root with the [Android build prerequisites](../site/build.md). Publish the four candidate modules to a fresh local Maven repository, then test and build the independent host. The tests use synthetic inputs and require no phone. The first build may download toolchain dependencies.

```sh
candidate=$(mktemp -d)
./gradlew -PDA_ONLINE_REPOSITORY="$candidate" onlineRepository
./gradlew -p tools/online-host -PDA_ONLINE_REPOSITORY="$candidate" testDebugUnitTest assembleRelease
```

Follow the [host repository configuration](../tools/online-host/settings.gradle.kts) and [dependency check](../tools/online-host/build.gradle.kts). All modules use the same `online` version in the [version catalog](../gradle/libs.versions.toml). The example resolves them from the local directory.

- Review the consent and submission calls in [Kotlin](../tools/online-host/src/main/java/com/detectany/example/KotlinHost.kt) or [Java](../tools/online-host/src/main/java/com/detectany/example/JavaHost.java).
- Follow the app's [confirmation screen](../app/src/main/kotlin/com/detectany/app/MainActivity.kt) and [session lifecycle](../app/src/main/kotlin/com/detectany/app/ScanSession.kt). Read [what leaves the phone](../site/privacy.md) before any live check.
- [Suggest an integration use case](https://github.com/lotty520/shark-android/issues/new?template=feature-request.yml) using a fictional example. GitHub sign-in is required. Issues are public. Omit customer details, app inventories and credentials.

## Consent and online checks

The online build requires [plan 5002](../protocol/OBSERVATIONS_V6.md) for L1, L2 and L3. The previous constructors, ticket callbacks and `collectAndSubmit` API have been retired.

After approval, the SDK requests a single-use ticket from /v6/tickets and sends one
request to /v6/collections on the same fixed HTTPS origin. Never downgrade or retry.
A 426 at ticket time requires an upgrade. Only HTTP 200 with a valid version 6 summary
bound to this plan, tier, round and coverage returns a result. HTTP 204 supplies no decision.
A real score of zero is distinct from a missing score. Hardware proof is separate from risk.

The SDK negotiates lossless upload compression with each L2 or L3 ticket. This works
with both consent entry points and requires no host configuration. L1 and gateways
without a recognized offer use the original frame. The SDK never resends the frame
if a compressed submission fails. Compression does not change the approved inputs.
Keep the packaged `detectany-upload.fp` resource when customizing resource filters.

The fixed JNI snapshot can include one directory metadata check. Only its ordinal
and state leave the reader. Its display evidence never affects a score.
The SDK manifest requests no permissions. A host supplies INTERNET for transport and
ACCESS_NETWORK_STATE for network observations. On Android 15 and later the app declares
DETECT_SCREEN_RECORDING for the visibility of its own window. Hosts may omit it.
No callback starts before consent. Foreground input is cleared on pause and listeners stop
at cancellation, expiry or completion. Unavailable evidence must remain unavailable.

The default builds contain no private package selectors. `ScanConsent.candidate(tier)`
keeps the existing host behavior. Only an isolated host that supplies a fixed table
can use that local matching path.

The Android app uses `ScanConsent.candidateWithInventory(tier)` at L2 and L3.
This requires explicit approval to send raw visible third-party package names and
third-party accessibility component names with their configured and enabled states.
The server matches them in memory. System apps, updated system apps and unresolved
owners are excluded from these lists. No accessibility events are read. L1 uses
`ScanConsent.candidate(tier)` and never opens either reader.

For each review, create a fresh consent object. Display the full
`candidateNotice(context)` or pair a tier-specific summary with an expandable copy of
that notice before any ticket or read. Keep the purpose, sensitive data categories,
destination, retention and one-time transfer terms visible before approval. Call `approve()` only in response to an
explicit affirmative action and `close()` on dismissal, cancellation or loss of foreground.
After approval call `OnlineSdk.submitCandidate(activity, review)` once on a worker.
Only an accepted receipt has a result. NO_DECISION has no score.
One review covers one plan, tier and round. Discard the review after that attempt.

## Optional host observation for one round

The default app has no endpoint reader. A host can use a separate L2 or L3 review to
bind an existing observation when creating the review, before presenting its notice.

```kotlin
val review = ScanConsent.candidate(tier) { budgetMs ->
    currentRound.observationWithin(budgetMs) ?: InstrumentTargets.unavailable()
}
present(review.candidateNotice(context))
```

Here `currentRound` and `present` belong to your host. Return `InstrumentTargets.direct(port)`
or `upgraded(port)` for one matching observation, `noMatch()` for a completed negative
check, and `unavailable()` for missing evidence. The SDK supplies a maximum of 300 ms.
Use only data already available for the current round. Never initiate a connection from
the callback or reuse an earlier observation. Declining, missing a ticket or losing the
foreground prevents accepting a match. Submit the approved review through the same
worker entry above. L1 rejects reader registration.

## Local checks

Use a new empty directory for each local SDK publication.

```sh
candidate=$(mktemp -d)
./gradlew -p protocol build
./gradlew -PDA_ONLINE_REPOSITORY="$candidate" onlineRepository test :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease :app:lintDebug :online-sdk:lintRelease :app:verify16kAlignment
python3 scripts/check_online_candidate.py "$candidate" --apk app/build/outputs/apk/debug/app-debug.apk --apk app/build/outputs/apk/release/app-release-unsigned.apk
./gradlew -p tools/online-host -PDA_ONLINE_REPOSITORY="$candidate" testDebugUnitTest assembleRelease
python3 -B scripts/test_public_artifacts.py
python3 -B scripts/record_online_candidate.py "$candidate"
```

Run these checks in a clean checkout with the standard Android debug keystore.
The build record in `build/online-candidate.json` covers the SDK graph, both app variants,
the instrumentation APK and the independent host. The check compares both debug certificates
with the local debug keystore and scans the three runtime APKs. It rejects retired assets and encoders. This development record cannot authorize a release.

## Timeouts and delivery

A single 7,500 ms deadline starts when the SDK receives the L2 submission.
It covers setup, ticketing, local work, upload and summary validation. Each
HTTP request still has a 5,000 ms ceiling. Local work after the ticket has
at most 2,500 ms. The earliest applicable deadline wins. On timeout the SDK
returns no score or coverage. NOT_SENT means the collection was never started.
UNKNOWN means the server may already have processed it. Never retry automatically.
L1 and L3 allow 500 ms and 10,000 ms of local work after the ticket.
Their overall limits are 10,500 ms and 20,000 ms, including both HTTP calls.
The separate L3 device proof window remains 5,000 ms. If key deletion cannot
be verified, the SDK discards the chain. A failed ticket or invalid local frame
returns NOT_SENT. Only a 4xx from the collection endpoint returns REJECTED.

## Upgrading from RC10

Rebuild all four Maven components at the same version from the [current catalog](../gradle/libs.versions.toml). Create a new consent for every
attempt. The app and the SDK only submit v6 requests. A host with an existing endpoint
reader must supply the single matched port for a positive transport and omit it otherwise.
The default app has no such reader. L2 and L3 preserve independent input availability.
L3 binds these states to the challenge and records a separate device proof deadline.
The application still makes no local risk decision.
