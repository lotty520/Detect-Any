# Changelog

## Shark v0.8.0 (28)

Detect-Any is now Shark. The Android client, SDK and observation protocol remain open source. [Compare three synthetic samples](https://shark.pvxhome.com/) without scanning a device. Each Android check requires approval and an internet connection. Previous offline APKs remain available in the release history.

- Verify the signed APK digest, improve SIM and power checks, and compress eligible L2 and L3 submissions.
- Use the Shark line mark for the Android launcher, status card, documentation and demo. Show all three check levels and their data sharing terms on one screen.
- Route L1, L2 and L3 to Shark after per-scan consent. Keep scores and hardware verification on the server.
- Separate the development application ID from existing installs.
- Retire offline scoring, local signature updates, pilot replay and offline report exports in this branch.
- Track coverage gaps and hardware attestation status explicitly.

Earlier versions are listed at https://github.com/lotty520/shark-android/releases .
