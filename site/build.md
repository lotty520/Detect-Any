# Build Shark for Android

Open-source Android client, SDK and observation protocol.

```sh
./gradlew :app:assembleDebug
```

<div class="shark-source" markdown="1">

- [`app/` Android client](https://github.com/lotty520/Detect-Any/tree/brand/shark-material3/app)
- [`online-sdk/` SDK integration](https://github.com/lotty520/Detect-Any/tree/brand/shark-material3/online-sdk)
- [`protocol/` Observation protocol](https://github.com/lotty520/Detect-Any/tree/brand/shark-material3/protocol)

</div>

Apache-2.0 · [View license](https://github.com/lotty520/Detect-Any/blob/brand/shark-material3/LICENSE)

## Set up a checkout

Use JDK 17+, Android SDK 35, NDK 25.2.9519653 and CMake 3.22.1. The online candidate is on a separate branch. Run the build command above from its root.

```sh
git clone --branch brand/shark-material3 https://github.com/lotty520/Detect-Any.git
cd Detect-Any
```

The debug APK is at `app/build/outputs/apk/debug/app-debug.apk`. Install it alongside the legacy app to review the consent screens. The gateway accepts only controlled validation. Use the [synthetic demo](https://shark.pvxhome.com/) to try all three outcomes without uploading device data.

This branch has no official APK or desktop installer. For a [previous release](https://github.com/lotty520/Detect-Any/releases), compare the APK's SHA-256 digest with that release's checksum before installing.

## Verify and contribute

```sh
./gradlew -p protocol build
./gradlew test :app:lintDebug :app:verify16kAlignment
python3 scripts/check_public_docs.py --apk app/build/outputs/apk/debug/app-debug.apk
```

Include coverage, OS version, build and result in the [device report](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml). Omit identifiers, certificates, tickets, screenshots and raw reports. See the [privacy guide](privacy.md).
