---
title: Android device integrity checks
description: Try three sample results without scanning your phone. Download the signed Shark APK, compare data sharing by level or test the open-source Android SDK.
hide:
  - navigation
  - toc
---

<div class="shark-home" markdown="1">
<div class="shark-hero" markdown="1">
<div class="shark-intro" markdown="1">

# Android integrity checks

Compare three sample results without scanning your phone. Real checks look for risk signals such as runtime instrumentation and send data to Shark in Kuala Lumpur only with your approval.

[Try demo (Chinese)](https://shark.pvxhome.com/){ .md-button .md-button--primary }
[Download APK · v0.8.0](https://github.com/lotty520/shark-android/releases/download/v0.8.0/Shark-v0.8.0.apk){ .md-button }

[Verify APK](build.md#install-the-signed-app) · [Data sharing](privacy.md) · [Evaluate SDK](https://github.com/lotty520/shark-android/blob/main/online-sdk/README.md#evaluate-the-sdk-locally)

</div>

<fieldset class="shark-preview">
  <legend>Synthetic browser results</legend>
  <input type="radio" name="sample" id="full" aria-controls="full-example" checked>
  <label for="full">Complete</label>
  <input type="radio" name="sample" id="limited" aria-controls="limited-example">
  <label for="limited">Signal</label>
  <input type="radio" name="sample" id="missing" aria-controls="missing-example">
  <label for="missing">Missing proof</label>
  <section class="shark-example" id="full-example">
    <strong><img src="assets/brand/shark.svg" alt="" width="48" height="48">Low risk</strong>
    <dl><dt>Risk score</dt><dd>0</dd><dt>Checks complete</dt><dd>4 of 4</dd></dl>
    <p>No risk points in these four sample checks. A zero score applies only to what was checked.</p>
  </section>
  <section class="shark-example" id="limited-example">
    <strong><img src="assets/brand/shark.svg" alt="" width="48" height="48">Risk signal</strong>
    <dl><dt>Risk score</dt><dd>14</dd><dt>Checks complete</dt><dd>3 of 4</dd></dl>
    <p>This sample has a runtime instrumentation signal, incomplete coverage and no rating.</p>
  </section>
  <section class="shark-example" id="missing-example">
    <strong><img src="assets/brand/shark.svg" alt="" width="48" height="48">No decision</strong>
    <dl><dt>Risk score</dt><dd>No score</dd><dt>Checks complete</dt><dd>4 of 4</dd></dl>
    <p>All four checks ran. The required proof is missing, so Shark withheld the score.</p>
  </section>
</fieldset>
</div>

<div class="shark-install" markdown="1">

**Android 7.0+ · ARM 32/64-bit** [Release notes](https://github.com/lotty520/shark-android/releases/tag/v0.8.0) · [SHA256SUMS](https://github.com/lotty520/shark-android/releases/download/v0.8.0/SHA256SUMS)

**Migrating from Detect-Any v0.7.0?** Export reports first. The new signature requires uninstalling the old app, which deletes local data.

</div>

## Choose what to share

Review the fields before each check. Shark sends them once over HTTPS to **Kuala Lumpur, Malaysia**. You can cancel before sending. Sent data cannot be recalled.

<div class="shark-levels" markdown="1">

### L1 · Quick check

System paths, properties, tracing state, Shark's signing certificate and APK digest. Skips both the app and accessibility service lists.

### L2 · Full check

Adds runtime, network, SIM, display and input data, plus visible third-party package names and accessibility service components, configuration and enabled states. These can reveal app use and accessibility needs.

### L3 · Deep check

Adds boot and patch information and, when available, a hardware certificate chain that can include serial numbers. The private key stays on the device.

</div>

[Review all data fields](privacy.md) · [Understand scores and limits](boundaries.md)

## Evaluate Shark in your app

The Android client, SDK and observation protocol are open source under [Apache 2.0](https://github.com/lotty520/shark-android/blob/main/LICENSE). The Shark service verifies hardware evidence, applies risk rules and returns a result. You can test the candidate SDK locally with synthetic data before considering service access.

<div class="shark-source" markdown="1">

- [`online-sdk/` Test the SDK locally](https://github.com/lotty520/shark-android/blob/main/online-sdk/README.md#evaluate-the-sdk-locally)
- [`tools/online-host/` Explore Kotlin and Java examples](https://github.com/lotty520/shark-android/tree/main/tools/online-host)
- [`protocol/` Inspect the data contract](https://github.com/lotty520/shark-android/blob/main/protocol/OBSERVATIONS_V6.md)
- [`app/` Build the Android client](build.md#build-from-source)

</div>

[Discuss an integration use case](https://github.com/lotty520/shark-android/issues/new?template=feature-request.yml) with a fictional example, or [share a redacted device result](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml). GitHub sign-in is required. Issues are public. Keep customer details, identifiers, app lists and raw reports private.

[Report a detection problem](https://github.com/lotty520/shark-android/issues/new/choose) · [Report a vulnerability privately](https://github.com/lotty520/shark-android/security/advisories/new) · [Contribute](https://github.com/lotty520/shark-android/blob/main/CONTRIBUTING.md) · [Brand assets](assets/brand/credits.md)

</div>
