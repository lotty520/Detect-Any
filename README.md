<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/assets/brand/shark-logo-dark.svg">
  <img src="site/assets/brand/shark-logo.svg" width="212" alt="Shark">
</picture>

English · [简体中文](README.zh-CN.md)

**Android integrity checks with online decisions.** Shark continues Detect-Any with an open-source [Android client](app/build.gradle.kts), [SDK](online-sdk/README.md) and [observation protocol](protocol/README.md). Shark runs the risk policy, key attestation verification and scoring on the server.

[Try the synthetic demo](https://shark.pvxhome.com/) · [Review data handling](site/privacy.md) · [Report a device result](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml)

[Download Shark v0.8.0 for Android](https://github.com/lotty520/shark-android/releases/download/v0.8.0/Shark-v0.8.0.apk) · [Release notes and SHA-256](https://github.com/lotty520/shark-android/releases/tag/v0.8.0)

Verify the APK against `SHA256SUMS`. **Coming from Detect-Any v0.7.0?** Export your reports first. The signing certificate changed, so you must uninstall the old app before installing Shark. Uninstalling deletes local data. The browser demo uses three fixed samples and never inspects your phone.

The online build requires plan 5002 for every tier. The Kuala Lumpur gateway processes checks over HTTPS. Each device check needs separate consent. See the [build guide](site/build.md) and [project documentation](https://lotty520.github.io/shark-android/).
The public APK and SDK contain no private package list. See the [data contract](protocol/OBSERVATIONS_V6.md).

From build 27, the standalone demo declares `QUERY_ALL_PACKAGES` to query installed apps. The SDK and example host do not request this permission. Since build 25, approving L2 or L3 sends visible third-party package names and accessibility service components with their configuration and enabled states to Shark in Kuala Lumpur. This can reveal app use and accessibility needs. L1 skips both lists.

## Build and try

Use JDK 17+, Android SDK 35, NDK 25.2.9519653 and CMake 3.22.1. The app targets ARM devices running Android 7 or later.

```sh
./gradlew :app:assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

Open Shark to review the disclosure for each level and dismiss it. A separate private build is restricted to designated test devices. At L2 and L3 that build sends the package and component names of enabled accessibility services to Shark for classification. There is no fallback to older plans or offline scoring.

The development package uses a separate application ID and can coexist with an older offline APK. L3 requires a signer registered by the service operator. Self-built APKs with other signing keys cannot establish a trusted app identity.

## Interpret a result

Only a validated server decision can show a risk score. Zero applies to the covered observations. Missing proof, incomplete coverage and unknown delivery have distinct meanings. No result triggers a local score or automatic retry.

See [current limits](site/boundaries.md), [SDK integration](online-sdk/README.md), [contributing](CONTRIBUTING.md) and [private vulnerability reporting](SECURITY.md). The client is licensed under [Apache 2.0](LICENSE).
