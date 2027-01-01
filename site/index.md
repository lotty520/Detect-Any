# Android integrity checks

Detect-Any is now Shark. Each Android check requires your approval. The client, SDK and observation protocol are open source. A server evaluates each submitted check.

[Try three synthetic samples](https://shark.pvxhome.com/){ .md-button .md-button--primary }
[Build the client](build.md){ .md-button }

The browser demo uses fixed samples. It does not scan your phone. The Android build uses plan 5002 and is under controlled validation.

[Previous offline APKs](https://github.com/lotty520/shark-android/releases/latest) use a different architecture. Match the APK's SHA-256 digest to its release notes before installing.

## Choose a level

| Level | Scope |
| --- | --- |
| L1 | Fixed paths, system property values, app signing certificate, code and tracing state |
| L2 | L1 plus system, runtime, network, display and foreground input observations |
| L3 | L2 plus boot and patch declarations, launch version group and hardware key attestation |

Check [privacy](privacy.md) before consenting. See [coverage limits](boundaries.md) before interpreting a zero or a missing score.

[Share a redacted device summary](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml)

[Report a problem](https://github.com/lotty520/shark-android/issues/new/choose) · [Report a vulnerability privately](https://github.com/lotty520/shark-android/security/advisories/new) · [Brand assets](assets/brand/credits.md)
