<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/assets/brand/shark-logo-dark.svg">
    <img src="site/assets/brand/shark-logo.svg" width="224" alt="Shark">
  </picture>
</p>

English · [简体中文](README.zh-CN.md)

# Android device integrity checks

**Shark shows risk signals alongside detection coverage.** Results can include signs of root access, code hooks or runtime instrumentation. The Android client, SDK and observation protocol are open source. The Shark service evaluates risk online after your approval.

[**Compare three samples**](https://lotty520.github.io/shark-android/) · [**Download APK v0.8.0**](https://github.com/lotty520/shark-android/releases/download/v0.8.0/Shark-v0.8.0.apk) · [**Evaluate the SDK**](online-sdk/README.md#evaluate-the-sdk-locally) · [Privacy](site/privacy.md)

Android 7.0+ · ARM 32/64-bit · [Verify the APK](#install-and-verify) · [Apache 2.0](LICENSE) · [![Android CI](https://github.com/lotty520/shark-android/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lotty520/shark-android/actions/workflows/ci.yml)

## Preview a result

The [browser demo (Chinese)](https://shark.pvxhome.com/) uses fixed synthetic samples. It never scans your phone. Its field counts differ from the Android app.

| Sample result | What the service returned |
| --- | --- |
| **0 · Low risk** | 4 of 4 checks complete. No points in the covered checks. |
| **14 · Risk signal** | 3 of 4 complete. A runtime instrumentation signal, incomplete coverage and no rating. |
| **No score** | 4 of 4 complete. Missing proof prevented a decision. |

A zero score applies only to the observations covered. An unavailable check cannot rule out a risk. [Read the limits](site/boundaries.md) · [See the SDK result fields](online-sdk/src/main/java/com/detectany/online/OnlineSdk.java)

## Install and verify

Compare the APK's SHA-256 digest with [SHA256SUMS](https://github.com/lotty520/shark-android/releases/download/v0.8.0/SHA256SUMS) and the [v0.8.0 release notes](https://github.com/lotty520/shark-android/releases/tag/v0.8.0) before installing. [Verification commands](site/build.md#install-the-signed-app) · [Release source](https://github.com/lotty520/shark-android/tree/v0.8.0)

> **Migrating from Detect-Any v0.7.0?** Export your reports first. The signing certificate changed, so uninstall the old app before installing Shark. Uninstalling deletes its local data.

## Choose what to share

Each Android check requires separate consent. The app submits observations over HTTPS to Shark in **Kuala Lumpur, Malaysia**. You can cancel before sending. Sent data cannot be recalled. [Review all data fields](site/privacy.md).

| Level | What the Android app checks and can send |
| --- | --- |
| **L1 · Quick** | File paths, system properties, app signing certificate, APK digest and tracing state. Skips both lists below. |
| **L2 · Full** | L1 plus runtime, network, SIM, display and input data, visible third-party package names and accessibility service components with configured and enabled states. These lists can reveal app use and accessibility needs. |
| **L3 · Deep** | L2 plus boot and patch information and a hardware certificate chain when available. It may contain serial numbers. The private key stays on the phone. |

The standalone app declares `QUERY_ALL_PACKAGES`. The SDK and example host do not. The public app contains no private matching table. A package name match alone adds no risk points and cannot verify a third-party app's contents.

## Explore the code

The [Android app](app/src/main/kotlin/com/detectany/app/MainActivity.kt) requests approval. The [SDK](online-sdk/README.md) obtains a one-use ticket and submits [v6 observations](protocol/OBSERVATIONS_V6.md). The Shark service applies its risk policy, verifies hardware evidence and returns a summary. The client checks the response before showing a score. It never scores offline or retries automatically.

**Integrating into an app?** [Run the synthetic host tests locally](online-sdk/README.md#evaluate-the-sdk-locally) and review the [Kotlin](tools/online-host/src/main/java/com/detectany/example/KotlinHost.kt) or [Java](tools/online-host/src/main/java/com/detectany/example/JavaHost.java) examples. The candidate SDK builds from source. Production service access and app registration are separate.

To build the development app, use JDK 17+, Android SDK 35, NDK 25.2.9519653 and CMake 3.22.1.

```sh
./gradlew :app:assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

The debug app has a separate application ID. You can review and dismiss each consent screen. L3 requires a registered signer to establish trusted app identity. [Build and test guide](site/build.md) · [Protocol overview](protocol/README.md)

## Contribute

[Share a device summary](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml) · [Report a false positive or missed detection](https://github.com/lotty520/shark-android/issues/new/choose) · [Suggest an integration use case](https://github.com/lotty520/shark-android/issues/new?template=feature-request.yml)

GitHub requires sign-in to submit a report. Issues are public. Use fictional examples for integration questions. Omit customer data, identifiers, app lists, screenshots and raw reports. [Contributing guide](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md)
