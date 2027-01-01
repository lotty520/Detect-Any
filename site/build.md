---
description: Verify a signed Shark APK, migrate from Detect-Any, build the Android client or evaluate the SDK with synthetic data.
---

# Install or build Shark for Android

## Install the signed app

For a device check, [download Shark v0.8.0 for Android](https://github.com/lotty520/shark-android/releases/download/v0.8.0/Shark-v0.8.0.apk) and [SHA256SUMS](https://github.com/lotty520/shark-android/releases/download/v0.8.0/SHA256SUMS) from the [same release](https://github.com/lotty520/shark-android/releases/tag/v0.8.0). You need Android 7.0 or later on a 32-bit or 64-bit ARM device. [Review data sharing](privacy.md) before a check.

**Migrating from Detect-Any v0.7.0?** Export reports first. The signing certificate changed. Uninstalling the old app deletes its local data and is required before installing Shark.

In the download directory, run the following on macOS or use `sha256sum Shark-v0.8.0.apk` on Linux. Compare the entire digest with the APK row of `SHA256SUMS` and the release notes. Stop if they differ.

```sh
shasum -a 256 Shark-v0.8.0.apk
```

On Windows use `Get-FileHash .\Shark-v0.8.0.apk -Algorithm SHA256` in PowerShell. The checksum verifies file consistency.

If you have Android SDK Build Tools, you can also verify the APK signature. Compare the **signer certificate SHA-256** with the certificate fingerprint in the release notes. This is a separate value from the file digest.

```sh
apksigner verify --print-certs Shark-v0.8.0.apk
```

[Older offline builds](https://github.com/lotty520/shark-android/releases) have different features.

## Build from source

Use JDK 17+, Android SDK 35, NDK 25.2.9519653 and CMake 3.22.1. The default branch contains development sources. To inspect the published app, see the [v0.8.0 source](https://github.com/lotty520/shark-android/tree/v0.8.0).

```sh
git clone https://github.com/lotty520/shark-android.git
cd shark-android
./gradlew :app:assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

The debug application ID ends in `.online`, so you can review and dismiss the notices alongside the release app. A custom signing key cannot establish a registered L3 app identity. Try the [synthetic demo](https://shark.pvxhome.com/) without uploading device data.

## Evaluate the SDK

The [local SDK guide](https://github.com/lotty520/shark-android/blob/main/online-sdk/README.md#evaluate-the-sdk-locally) uses a temporary Maven repository and a [standalone host](https://github.com/lotty520/shark-android/tree/main/tools/online-host) with synthetic tests. Service access and app registration are separate from building the client.

<div class="shark-source" markdown="1">

- [`app/` Android client](https://github.com/lotty520/shark-android/tree/main/app)
- [`online-sdk/` SDK integration](https://github.com/lotty520/shark-android/tree/main/online-sdk)
- [`protocol/` Observation protocol](https://github.com/lotty520/shark-android/tree/main/protocol)

</div>

Apache-2.0 · [View license](https://github.com/lotty520/shark-android/blob/main/LICENSE)

## Verify and contribute

```sh
./gradlew -p protocol build
./gradlew test :app:lintDebug :app:verify16kAlignment
python3 scripts/check_public_docs.py --apk app/build/outputs/apk/debug/app-debug.apk
```

Include coverage, OS version, build and result in the [device report](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml). Omit identifiers, certificates, tickets, screenshots and raw reports. See the [privacy guide](privacy.md).
