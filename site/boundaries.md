# Reading the result

A decision applies to the submitted observations. A score of zero cannot establish that the whole device is safe. Partial and unavailable checks reduce coverage. A compromised client can misrepresent ordinary observations.

The public build has no package list or endpoint reader. L3 reports hardware proof separately from the risk decision. The service checks the app identity and binds the proof to this submission. If verification is unavailable, the other observations can still support a score. A boot warning alone does not establish a false system claim. A missing score does not imply a compromised device.

A rejected request has no decision. Unknown delivery means the request may have reached the service. Starting again requires a new confirmation.

Results from older offline versions may differ because observations and policy have changed.

## Plan 5002

The online build uses only plan 5002.
After consent, the gateway returns a version 6 summary for the current check.
HTTP 204 means the test gateway accepted a request. It supplies no score or decision.

| Condition | Result in the candidate |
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
| Short input window or missing endpoint reader | Limited coverage. No clean finding is inferred. |

The app requests recording visibility on Android 15 and later. It cannot see the recorded
image through that permission. A host can omit the permission. The public demo declares
`QUERY_ALL_PACKAGES` starting with build 27. The SDK and example host do not declare it.
Android can still limit visibility. The public builds contain no private package table. A private test build can
include a fixed table in its native library. Anyone with that build could extract it.
