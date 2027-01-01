---
description: Learn how to interpret a zero score, missing evidence, limited coverage and hardware proof in Shark Android integrity results.
---

# Reading the result

Read the score alongside the coverage. [Compare three synthetic examples](https://shark.pvxhome.com/) without submitting device data.

- **Zero score.** No points were assigned for the covered observations. This cannot establish that the whole device is safe.
- **Limited coverage.** Some inputs or checks were incomplete. A score can still be present and a rating may be absent. The field count shows complete observations out of those planned. Policy coverage is evaluated separately.
- **No decision.** There is no score. Insufficient evidence alone cannot establish whether a device is compromised.

L3 reports hardware proof separately from the risk decision. The service checks the app identity and binds the proof to this submission. If verification is unavailable, the other observations can still support a score. A boot warning alone does not establish a false system claim. A compromised client can misrepresent ordinary observations.

A rejected request has no decision. Unknown delivery means the request may have reached the service. Starting again requires a new confirmation.

Results from older offline versions may differ because observations and policy have changed.

## What the public app can observe

The app contains no private matching table. It declares `QUERY_ALL_PACKAGES` starting with build 27. After approval for L2 or L3, the app sends visible third-party package names and accessibility service components with configuration and enabled states for server-side matching. **L1 skips both lists.** Visibility can be incomplete. The SDK and example host do not declare that permission. [See exactly what is sent](privacy.md).

The app does not actively connect to local ports. It reads file metadata and, on Android 7–9 where allowed, local socket names. The optional SDK callback for an existing port observation is separate and is absent from the public app. On Android 15 and later the app requests visibility of its window in a recording. That permission does not expose the recorded image.

## Evidence limits

The online build uses only plan 5002.
After consent, the gateway returns a version 6 summary for the current check.
HTTP 204 means the test gateway accepted a request. It supplies no score or decision.

| Observation | Interpretation |
| --- | --- |
| L1 or a host without a package source | No visible app or service inventory is read. |
| L2 or L3 with inventory consent | Shark matches visible third-party names on the server. Missing names cannot establish absence. |
| Configured service without Android enablement evidence | Configuration alone cannot establish that the service is enabled. |
| Exact third-party package name or registered alias | One B or C label per target. A different publisher can reuse the same package name. The match does not verify the certificate, APK contents or directory. |
| Similar name, different case or extra suffix | No match unless that exact spelling is registered. |
| Permission denied or a package cannot be seen | Restricted or unobserved. Installation status remains unknown. |
| Package, fixed directory or remote desktop match | Display evidence only. It adds no points. |
| An enabled service is observed separately | Shark evaluates the service and handles repeated observations. |
| Mismatched list version or invalid data | Rejected before a decision. |
| Short input window or missing host port observation | Limited coverage. No clean finding is inferred. |

A separate private test build can include a fixed table in its native library. Anyone with that build could extract it. Public app results show a summary, not individual package matches.

[Report a redacted device result](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml) or [choose a false positive or missed detection report](https://github.com/lotty520/shark-android/issues/new/choose). Keep raw reports and app lists private.
