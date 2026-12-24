# Detect-Any

**English** | [简体中文](README.zh-CN.md)

Android environment integrity scanner for **Android 7.0 and later**. Inspect signs of root, code injection, virtualization and remote control on an ARM device without granting root access.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![minSdk](https://img.shields.io/badge/minSdk-24_(Android_7.0)-orange.svg)](app/build.gradle.kts)
[![16KB](https://img.shields.io/badge/Page_Size-16KB_Aligned-green.svg)](site/build.md)
[![CI](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml/badge.svg)](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml)

## Try it

[![Download APK](https://img.shields.io/badge/Download-Latest_APK-3DDC84?logo=android&logoColor=white)](https://github.com/lotty520/Detect-Any/releases/latest)

Download the APK from https://github.com/lotty520/Detect-Any/releases/latest and compare its SHA-256 checksum with the release notes. Open the app and tap **Start Scan** to run L2.

![Detect-Any UI v19 showing a sample scan, risk types and capabilities](screenshots/demo-scan-v19.gif)

## Read a scan

| Tier | What runs | When to use it |
| --- | --- | --- |
| L1 Quick | Filesystem paths and system properties | Check a small set of visible traces |
| L2 Full | Twelve collectors, including process memory and device settings | Inspect the environment and review individual findings |
| L3 Deep | L2 plus Android key attestation | Check the certificate chain and compare attested fields with local observations |

1. Read the 0–100 score, risk rating and verdict alongside coverage. The score summarizes evidence strength. Retry an incomplete scan.
2. Tap a [risk type](site/detection.md#risk-report) to see its evidence in **Threats**. The number in parentheses counts observations. Installed-app matches appear separately and carry no points.
3. In **Threats**, expand one risk type at a time. Use **Filter** to narrow findings by evidence strength. Tap a finding to inspect the rule, collector and observations. After L2 or L3, tap **Development & debugging** to review eight unscored readings, even when there are no findings.

**Settings → Language** switches between the system default, Simplified Chinese and English without clearing the current scan. Rule identifiers, technical evidence and JSON reports retain their original values.

L1 and L2 can run offline. Some checks contact services on the device over loopback. Builds with signed updates enabled can check GitHub at startup. L3 can request Google's public attestation revocation list. Review exported reports for personal information before sharing.

## Build and test

Use JDK 17, Android SDK 35, NDK 25.2.9519653 and CMake 3.22.1. See the [build guide](site/build.md) for SDK setup, supported architectures and device tests.

```bash
git clone https://github.com/lotty520/Detect-Any.git
cd Detect-Any
./gradlew :app:assembleDebug
./gradlew test :app:verify16kAlignment
```

Installed-app checks are optional. Debug builds read [local app lists](site/detection.md#local-app-lists) when present. Use `-PDA_LOCAL_APP_LISTS=false` to omit them. Release builds always exclude the lists. Keep configured debug APKs and build outputs private.

## Documentation

Read the guide at https://lotty520.github.io/Detect-Any/ or browse the files here.

- [Detection coverage and scoring](site/detection.md) explains each collector and the verdict rules.
- [Threat model and limits](site/boundaries.md) describes what the app can observe.
- [Accuracy and testing](site/accuracy.md) describes clean controls and positive cases.
- [Two false positives on stock devices](site/essay-oem-fp-forensics.md) traces the causes and fixes.
- [Contributing](CONTRIBUTING.md) covers changes, tests and reporting issues.

## License

Apache License 2.0 — see [LICENSE](LICENSE)

## Acknowledgments

- Community research: [Chunqiu Detector](https://github.com/mingzun09/Chunqiu-Detector-Problem-solution), [vvb2060/MagiskDetector](https://github.com/vvb2060/MagiskDetector)
- [OWASP MASTG](https://mas.owasp.org/MASTG/) resilience methodology baseline
