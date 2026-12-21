# Detect-Any

Detect-Any checks an Android device for signs of modification and shows the observations behind each finding. It runs on Android 7.0 and later on ARM devices. No root access is required.

[Download the latest APK](https://github.com/lotty520/Detect-Any/releases/latest){ .md-button .md-button--primary }
[Build from source](build.md){ .md-button }

## Your first scan

Start with **L2 Full**. Tap **Start Scan**, then check **Capabilities** to see which collectors completed. In **Threats**, open a finding to see what triggered it.

![L2 scan on an Android emulator](https://raw.githubusercontent.com/lotty520/Detect-Any/main/screenshots/demo-scan-v18.gif)

A developer phone with USB debugging enabled can show a finding even when nobody is connected. Review the [evidence grades](detection.md) and [limits of observation](boundaries.md) before acting on a result.

## Choose a guide

| Question | Guide |
| --- | --- |
| Which signals did the scan check? | [Collectors and scoring](detection.md) |
| What could a scan miss? | [Threat model and limits](boundaries.md) |
| How can I check a possible false positive? | [Accuracy and testing](accuracy.md) |
| Why did two stock devices score highly? | [Engineering case study](essay-oem-fp-forensics.md) |
| How do I report a missed detection? | [Deep-hiding challenge](challenge.md) |

Source code and Apache 2.0 license at https://github.com/lotty520/Detect-Any.
