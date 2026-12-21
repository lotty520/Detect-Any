# Threat model and limits

Detect-Any observes the environment available to an ordinary Android application. A finding identifies a condition worth reviewing. It cannot establish who caused the condition, whether the user consented or whether an account is at risk.

## What the app can observe

| Scenario | Evidence the app can collect | Where the evidence stops |
| --- | --- | --- |
| Root frameworks such as Magisk, KernelSU or APatch | Package, filesystem, boot state and runtime observations | Installation alone cannot demonstrate active privileges. Kernel-only changes may leave no visible trace. |
| Process injection and instrumentation such as Zygisk, LSPosed or Frida | Loaded code, unexpected memory mappings, local service behavior and changes to executable code | Visibility depends on the current process, timing and Android restrictions. A scan can miss short-lived changes. |
| Device identity and attestation | Differences across reported properties, boot information and certificate fields | Stock firmware can ship inconsistent properties. A missing attestation leaves a gap in coverage. |
| Emulation, containers and cloud devices | Hardware, sensor, graphics and battery observations | Real hardware passed through to a virtual environment can resemble a physical phone. |
| Remote access, recording and automation | Display ownership, accessibility settings and debugging state | Presentations, assistive technology and development tools can produce similar observations. |

## Read the result in context

A low score on a limited scan leaves the unavailable checks unresolved. For example, if Android restricts access to socket information, the app cannot use that missing information to establish that a service has stopped. Check **Capabilities**, repeat the same tier and compare the [coverage and verdict rules](detection.md).

A high score can also reflect a legitimate configuration. Review the individual observations before taking action. See [two examples from stock devices](essay-oem-fp-forensics.md).

## Network and data

L1 and L2 do not need an external service. Local endpoint checks may use loopback sockets. When configured, the app checks for signed signature updates at startup. L3 can fetch Google's revocation data and use a local snapshot when available. Network failures can limit freshness.

An exported report may reveal details about the device or installed software. Share only the information needed to reproduce the finding. See [how to report a result](challenge.md).
