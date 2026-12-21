# Detection coverage and scoring

Each collector inspects one part of the device environment. The engine runs the selected collectors in parallel, evaluates rules and builds a report with findings, scores and coverage.

## Collector catalog

L1 Quick runs C1 and C3. L2 Full runs C1 through C12. L3 Deep adds C13. Individual checks depend on the Android version, hardware and permissions.

| ID | Area | Examples of observations |
| --- | --- | --- |
| C1 | Filesystem | Known paths and inconsistent file access results |
| C2 | Mounts | Overlay mounts and their backing directories |
| C3 | Properties | Boot state, build fields and framework properties |
| C4 | Endpoints | Visible local sockets associated with known tools |
| C5 | Applications | Visible package signatures and APK contents |
| C6 | Process memory | Loaded libraries and differences between memory maps and the loader's view |
| C7 | Code integrity | Function entry bytes and imported function addresses |
| C8 | Runtime behavior | Differences between operating system interfaces and security policy observations |
| C9 | Instrumentation | Local service responses, thread names and executable mappings |
| C10 | Virtual environments | Emulator properties, sensors, graphics and container traces |
| C11 | Device settings and behavior | VPN, proxy, accessibility, SIM state and clock differences |
| C12 | Screen sharing | Debugging state, virtual displays, overlays and remote desktop indicators |
| C13 | Key attestation | Certificate chain, revocation information and consistency of attested fields |

## How the verdict works

| Grade | Base weight | Example | Effect |
| --- | ---: | --- | --- |
| A | 40 | A verified-boot contradiction | One A finding is conclusive |
| B | 15 | A recognized instrumentation protocol response | Two B findings must have distinct rule IDs and distinct evidence domains |
| C | 5 | A residual path or a configuration setting | An individual trace only contributes weight |

A domain is the attributed framework when available, otherwise the finding category. Two B findings about the same framework cannot establish an independent pair. The one C-only rule requires designated indicators in **all three** subsystems associated with a virtual device — SIM absence, battery anomalies and absent sensors. Three battery traces alone cannot satisfy it.

The engine counts duplicate evidence once per scan and applies each matching rule's weight once. It groups the weights by domain and uses square roots to reduce the effect of repeated signals in one domain. The default score range is **0–49** for an inconclusive result and **50–100** for a conclusive result. The verdict determines the range.

## Compare two scans

Read coverage before comparing scores. A complete scan covers the scheduled collectors. A limited scan has a known gap. Retry an incomplete scan before drawing conclusions.

The app compares adjacent scans with the same scope and complete coverage. It also allows the same platform restriction on C4 in both scans when neither has C4 findings. JSON reports include coverage from schema version 2 onward.

See [threat model and limits](boundaries.md) for situations where evidence can be misleading or unavailable.
