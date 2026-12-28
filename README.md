# Detect-Any

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml/badge.svg)](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml)
[![Android 7.0+](https://img.shields.io/badge/Android-7.0%2B-3DDC84)](app/build.gradle.kts)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Detect-Any is an **open-source Android integrity scanner** that runs without root access. Check for signs of root, code injection, virtualization and remote control, then trace each finding back to the rule and observations that triggered it.

[**Download APK**](https://github.com/lotty520/Detect-Any/releases/latest) · [Documentation](https://lotty520.github.io/Detect-Any/) · [Build from source](#build-from-source) · [Share a device report](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml)

**[Try the online demo](https://shark.pvxhome.com/)** (in Chinese) · Compare three synthetic samples to see why a score of zero differs from no score. The demo does not scan your device.

## Quick start

Requires Android 7.0 or later on ARM (`arm64-v8a` or `armeabi-v7a`). The [v0.7.0 APK](https://github.com/lotty520/Detect-Any/releases/tag/v0.7.0) is a debuggable build for diagnostic testing.

1. Download the `.apk` under **Assets**. Verify its SHA-256 checksum against the release notes before installing.
2. Open Detect-Any, keep **L2 Full** selected and tap **Start Scan**.
3. Check **Capabilities** for any limits. Tap a reported risk type to inspect its evidence in **Threats**.

**Testing a stock phone?** [Share a short summary](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml) even if nothing was flagged. Include coverage limits. Keep screenshots, raw reports and device identifiers private.

![Detect-Any v0.7.0 showing the L2 scan screen and a sample report with three risk types](screenshots/social-preview.png)

<details>
<summary>Why do 4 findings appear under 3 risk types? (12-second demo)</summary>

Two findings share the code `R101` (kernel root indicators). The other two concern system mounts and a virtual environment.

![L2 scan showing the score, grouped findings and coverage for each check](screenshots/demo-scan-v19.gif)

</details>

Switch between English, Simplified Chinese and the system default in **Settings → Language**. The current scan, rule IDs and JSON data stay intact.

## Scan modes

| Mode | What it checks |
| --- | --- |
| **L1 Quick** | File paths and system properties |
| **L2 Full** (default) | L1 plus checks for process memory, code integrity, device settings and screen sharing, among others (12 collectors total) |
| **L3 Deep** | L2 plus Android key attestation to verify the certificate chain and compare attested fields with local readings |

## Reading the results

- **Check coverage first.** A score below 40 appears as **Unrated** when coverage is limited or incomplete. Retry an incomplete scan.
- **Review the evidence behind the score.** The score (0–100) summarizes evidence strength. A single weak finding is inconclusive. In **Threats**, filter by [evidence grade](site/detection.md#how-the-verdict-works) or tap a finding to see its rule and source.
- **USB debugging alone adds no points.** All eight readings under **Development & debugging** are unscored, as are matches against local app lists.
- **On `main` after v0.7.0**, tracing is sampled once per scan. R204 means a tracer was visible to this process at that moment. R203 covers instrumentation indicators. A local endpoint alone cannot establish that Frida is running inside the app.

The [root assessment](site/detection.md#root-assessment) on `main` was added after v0.7.0. **Suspected ROOT** groups related traces from one scan. It adds no points and cannot confirm root access.

## Privacy and network access

L1 and L2 work offline. Some checks use loopback connections to local services. If database updates are enabled, the app may check GitHub for signed updates at startup. L3 may fetch Google's public certificate revocation list.

Use **Settings → Export report** to save the latest scan as [JSON](site/detection.md#json-version-3). Review the file before sharing it. Rule IDs and framework names can reveal installed software.

[Report a security vulnerability privately](SECURITY.md) or [choose a public feedback form](https://github.com/lotty520/Detect-Any/issues/new/choose).

## For developers

The [online Android SDK](online-sdk/README.md) is a separate release candidate. Its public interface supports L1 for evaluation with a configured server. Online L2 remains disabled. The downloadable scanner runs L2 locally.

## Build from source

Install JDK 17, Android SDK 35, NDK 25.2.9519653 and CMake 3.22.1. Set `ANDROID_HOME` or specify `sdk.dir` in `local.properties`.

```bash
git clone https://github.com/lotty520/Detect-Any.git
cd Detect-Any
./gradlew :app:assembleDebug
./gradlew test :app:verify16kAlignment
```

The debug APK is at `app/build/outputs/apk/debug/app-debug.apk`. The last command runs host tests and checks 16 KB page alignment. See the [build guide](site/build.md) for device tests and the module map.

<details>
<summary>Optional local app lists for debug builds</summary>

Debug builds include [local app lists](site/detection.md#local-app-lists) when present unless you pass `-PDA_LOCAL_APP_LISTS=false`. Release builds always exclude them. Keep build outputs containing private lists confidential.

</details>

## Documentation and contributing

- [Collector catalog](site/detection.md#collector-catalog) · [Risk codes](site/detection.md#risk-codes) · [Threat model and limits](site/boundaries.md)
- [Accuracy and testing](site/accuracy.md) · [How two stock devices triggered false positives](site/essay-oem-fp-forensics.md)
- [Contributing](CONTRIBUTING.md) · [Reporting a false positive or missed detection](CONTRIBUTING.md#report-a-finding)

## Acknowledgments

[Chunqiu Detector](https://github.com/mingzun09/Chunqiu-Detector-Problem-solution) and [MagiskDetector](https://github.com/vvb2060/MagiskDetector) provided community research. The [OWASP Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/) informed the resilience tests.

## License

[Apache License 2.0](LICENSE)
