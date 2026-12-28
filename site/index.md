---
hide:
  - toc
title: Detect-Any
---

# Android integrity scanner

Check for signs of root, code injection, virtualization and remote control. Open a finding to see the rule that triggered it and the observations behind it.

[Download APK](https://github.com/lotty520/Detect-Any/releases/latest){ .md-button .md-button--primary }
[Try the online demo](https://shark.pvxhome.com/){ .md-button }
[View on GitHub](https://github.com/lotty520/Detect-Any){ .md-button }

Why can all four checks finish without a risk score? The demo (in Chinese) lets you compare three synthetic samples without installing anything or scanning your device.

Diagnostic build · Android 7.0+ on ARM64 or ARMv7 · No root required · Apache 2.0 · [Chinese guide](detection.zh-CN.md)

![Scan screen and an example report with three risk types](https://raw.githubusercontent.com/lotty520/Detect-Any/main/screenshots/social-preview.png)

## Try a scan

1. Download the APK from **Assets**. The [v0.7.0 release](https://github.com/lotty520/Detect-Any/releases/tag/v0.7.0) is a debug-signed diagnostic build. Compare its SHA-256 checksum with the release notes before installing.
2. Keep **L2 Full** selected and tap **Start Scan**. Open **Capabilities** to see which checks ran and where Android limited access.
3. Tap a risk type to inspect the evidence in **Threats**. A weak finding alone is inconclusive. USB debugging alone adds no points.

[Watch the 12-second demo](https://raw.githubusercontent.com/lotty520/Detect-Any/main/screenshots/demo-scan-v19.gif) · [Read the scoring guide](detection.md) · [Understand the limits](boundaries.md)

## Help test a real device

A stock phone with no findings helps us compare Android versions and manufacturers. Limited scans are useful too. Include the model family, versions and coverage in a short summary. Keep screenshots, identifiers and full reports private.

[Share a device report](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml){ .md-button }
[Report a false positive or a miss](https://github.com/lotty520/Detect-Any/issues/new/choose){ .md-button }

## How we investigate findings

| Question | Guide |
| --- | --- |
| Why did two stock phones score 58 and 98? | [Read the investigation](essay-oem-fp-forensics.md) |
| How can I compare two scans? | [Accuracy and testing](accuracy.md) |
| What can I test on a modified device? | [Deep-hiding challenge](challenge.md) |
| What stays on my device? | [Privacy and network access](privacy.md) |

## Build and contribute

[Build the Android app](build.md), [make a first contribution](https://github.com/lotty520/Detect-Any/blob/main/CONTRIBUTING.md) or [report a security vulnerability privately](https://github.com/lotty520/Detect-Any/security/advisories/new).

The [online Android SDK](https://github.com/lotty520/Detect-Any/blob/main/online-sdk/README.md) is a separate release candidate. Its public interface offers L1 evaluation with a configured server. Online L2 remains disabled. The APK above can run L2 offline.
