# Detection coverage and scoring

Each collector inspects one part of the device environment. The engine runs the selected collectors in parallel, evaluates rules and builds a report with findings, scores and coverage.

## Collector catalog

L1 Quick runs C1 and C3. L2 Full runs C1 through C12. L3 Deep adds C13. Individual checks depend on the Android version, hardware and permissions.

| ID | Area | Examples of observations |
| --- | --- | --- |
| C1 | Filesystem | Known paths and inconsistent file access results |
| C2 | Mounts and system CAs | Overlay mounts, backing directories and matching system certificate authorities |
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

C1 counts scheduled paths as present, absent or inaccessible. Open **Capabilities → Filesystem & Mounts** to see how many paths were resolved (present plus absent) and how many were inaccessible. Errors are a subset of inaccessible paths. The optional `paths` object on the C1 coverage row contains the same counts in JSON. A permission denial carries no risk points. A path can pass an existence check while Android denies access to its metadata, so that combination alone does not establish a hook.

At L2 and L3, C1 reports a visible Hybrid Mount kernel module directory as weak evidence. That directory alone cannot identify the host framework or the active mount mode.

C2 matches the exact `APatch` source label on an overlay mount. A module directory name containing `magisk` cannot establish Magisk attribution. For an overlay at `/system/etc`, the `statfs` field shows whether the filesystem type agrees with the mount table (`match`, `mismatch` or `unavailable`). This check adds no extra points. A mount label alone cannot establish kernel interface access.

C2 checks system certificate authorities (CAs) visible to the app even when the mount table is unavailable. It skips user certificate entries. A match such as `system_ca.reqable` identifies a certificate profile. It cannot establish whether traffic is being intercepted. If the scan also reports a temporary CA directory mount, both findings appear in the report and only the profile contributes weight.

The bundled profiles cover specific certificate subjects used by Reqable, Charles, Burp Suite, Fiddler, mitmproxy and HTTP Toolkit. Custom or different subjects can go unmatched. A profile name alone does not identify the installer.

C11 checks the app network for VPN transport, reads visible always-on settings, and looks for HTTP, HTTPS, SOCKS, default, link, automatic (PAC) and global proxy settings. It reports at most one proxy and one VPN finding per scan, both grade C. An always-on setting alone does not establish an active connection. The scan does not download PAC scripts or include proxy addresses, script URLs or VPN package names in these findings.

For a proxy on the app's current link, the report includes `proxyLink` (WIFI, VPN, OTHER or UNKNOWN) and `linkProxyType` (HTTP or PAC). A VPN over Wi-Fi can advertise both transports. Its own link proxy is labeled **HTTP proxy on VPN** or **Automatic proxy (PAC) on VPN**. The separate **VPN active** finding can appear without a proxy. Process, default and global settings alone cannot identify the link. These observations do not establish how a particular request was routed.

When the app uses a VPN, C11 also checks separate Wi-Fi networks visible to the app. The optional `additionalWifiProxyTypes` field lists their proxy settings (HTTP, PAC or both). A VPN advertising Wi-Fi transport alone cannot produce this field. Both links share one proxy finding and score. The scan cannot tell which Wi-Fi connection, if any, carries the VPN traffic.

When a system CA profile and a proxy configuration or active VPN appear in the same scan, the CA details and JSON `networkContext` field show which conditions co-occurred. This adds no score and does not tie the connection to the certificate or product.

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

The app compares adjacent scans with the same scope and complete coverage. It also allows matching platform limits on C1, C4 or both when the path counts match and neither scan has a finding from a limited collector. JSON reports include coverage from schema version 2 onward.

See [threat model and limits](boundaries.md) for situations where evidence can be misleading or unavailable.
