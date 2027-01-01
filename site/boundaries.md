# Reading the result

A decision applies to the submitted observations. A score of zero cannot establish that the whole device is safe. Partial and unavailable checks reduce coverage. A compromised client can misrepresent ordinary observations.

The public build has no package list or endpoint reader. L3 reports hardware proof separately from the risk decision. The service checks the app identity and binds the proof to this submission. If verification is unavailable, the other observations can still support a score. A boot warning alone does not establish a false system claim. A missing score does not imply a compromised device.

A rejected request has no decision. Unknown delivery means the request may have reached the service. Starting again requires a new confirmation.

This development build has not passed full device parity checks against previous releases.

## Candidate plan 5002

All builds on this branch use plan 5002 exclusively. Online access is limited to controlled validation.
The isolated policy returns a version 6 decision summary for synthetic observations.
HTTP 204 means the test gateway accepted a request. It supplies no score or decision.

| Condition | Result in the candidate |
| --- | --- |
| No local package list | Unconfigured. No package queries. |
| Permission denied or a package cannot be seen | Restricted or unobserved. Installation status remains unknown. |
| Package, fixed directory or remote desktop match | Display evidence only. It adds no points. |
| An enabled service is observed separately | Shark evaluates the service and handles repeated observations. |
| Mismatched list version or invalid data | Rejected before a decision. |
| Short input window or missing endpoint reader | Limited coverage. No clean finding is inferred. |

The app requests recording visibility on Android 15 and later. It cannot see the recorded
image through that permission. A host can omit the permission. The public builds have no
private package table or broad package visibility permission. A private test build can
include a fixed table in its native library. Anyone with that build could extract it.
