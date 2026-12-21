# Deep-hiding challenge

If you already use a modified Android test device, you can help measure what Detect-Any can observe. Both detections and misses are useful. Only use a device you own or have permission to test.

## Report a result

1. Download the [latest APK](https://github.com/lotty520/Detect-Any/releases/latest) and run **L2 Full**.
2. Review **Capabilities** and **Threats**. Record any unavailable checks.
3. Share a redacted summary on [issue #1](https://github.com/lotty520/Detect-Any/issues/1).

| Include | Example of the detail needed |
| --- | --- |
| Environment | Model family, Android version, app and signature versions |
| Expected state | Which component was installed, whether it was active and how you verified that |
| Scan | Tier, coverage, score, verdict and relevant rule IDs |
| Comparison | What changed between the baseline and the test run |

Omit serial numbers, account names, private file paths and unrelated app details. Review screenshots before sharing. For a suspected false positive, describe the legitimate condition that triggered the finding and see [accuracy and testing](accuracy.md).

Check the [threat model](boundaries.md) for known limits on visibility.
