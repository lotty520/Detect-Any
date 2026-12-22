# Accuracy and testing

A false positive is a finding that incorrectly flags a legitimate condition. A false negative is a missed condition that was independently confirmed to be present. Testing both cases helps distinguish an unreliable signal from a missing observation.

## Establish a clean baseline

Before committing a change to a probe, signature or evidence grade, test a clean emulator and each clean device in the verification matrix. Use the same scan tier, app build settings and device state for comparisons.

1. Record a baseline before the change. Include Android version, device model, scan coverage and relevant settings. Keep device identifiers and raw reports private.
2. Run L2 Full on a clean emulator after the change. No new finding should come from the changed probe. Existing emulator indicators should remain stable, with no new root, hook or instrumentation findings and no score increase.
3. Repeat on physical devices. Include legitimate variations such as vendor overlays, accessibility services, USB debugging and missing SIM cards. Inspect the source of any unexpected observation before assigning a grade.

## Compare debug environment readings

With matching debug and test APKs installed on an authorized device, run `bash scripts/debug_environment_check.sh "$SERIAL"`. The host reads three settings before and after one instrumented L2 scan. The test reports eight fields from the app process and does not adopt shell permissions. A successful shell command confirms access for the test host only. The script does not change settings, pairing or USB configuration.

Compare with **Development & debugging** in the scan summary after an ordinary L2 scan. Record the Android version, actual switch positions and connection state. The `powerSource` field describes the battery service reading. For disconnected or unauthorized devices, use the on-device view and record it before reconnecting. An unavailable host test cannot establish that a switch is off. Keep device identifiers and host keys private.

## Run the physical-device checks

The host package check needs Python 3 and a private `local/fp-package-markers.json`. Supply a nonempty JSON array of case-insensitive package substrings, for example `["org.example.fixture"]`. Missing markers or an unavailable package inventory stop certification with exit code 3. This file never goes into the APK.

Match the [local app list](detection.md#local-app-lists) configuration to the baseline. A positive profile that requires installed-app findings needs the corresponding local debug build.

Build both APKs and set the local shell variable `SERIAL` to the selected test device. The certification script installs both APKs on that device.

```bash
./gradlew :app:assembleDebug :app:assembleDebugAndroidTest
bash scripts/fp_certify.sh "$SERIAL"
```

The script checks selected inputs, runs an instrumented L2 scan and compares findings with a local baseline. For a new device, run with `--new`, review each observation and create the local file described by the script. Use the layout shown in `scripts/fixtures/mock-baseline.json`. The mock file illustrates the format only.

| Exit | Interpretation | Next step |
| --- | --- | --- |
| 0 | Passed the configured checks | Review coverage and any baseline drift |
| 1 | Failed a threshold or finding check | Investigate and repeat after fixing the cause |
| 2 | No established baseline or profile | Review the device state before defining expectations |
| 3 | Invalid run or environment error | Resolve the error and repeat |

Require an inconclusive clean verdict, zero A findings, no unexpected findings and a score within the approved limit. Treat missing expected findings as a reason to review the baseline. A partial permission limit on C1 leaves inaccessible paths unresolved. A platform limitation on C4 leaves endpoint coverage unresolved. Certification records each limit separately. A target that depends on a limited channel is ineligible for validation from that sample. Fully blocked collectors and unexpected errors invalidate the scan.

## Verify positive cases

Use an authorized test device with a known configuration. Verify the target state independently, run the scan, remove the condition and check that the device returns to baseline. Track installation and active behavior separately. Keep a missing device or unavailable observation marked as unverified.

For repeatable checks, place a local profile named after the serial or model in `scripts/tp-profiles/`. Use `scripts/fixtures/mock-serial.json` as a format example. Run `bash scripts/tp_certify.sh "$SERIAL"` to check the configured findings, score and verdict. Offline fixtures test the validation code and do not count as device evidence.

Read [how two stock phones exposed false positives](essay-oem-fp-forensics.md) or [report an observation](challenge.md).
