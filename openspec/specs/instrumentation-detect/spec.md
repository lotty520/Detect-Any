# instrumentation-detect Specification

## Purpose

Detect Frida-family dynamic instrumentation frameworks (all variants including anti-detection forks), objection toolkits, and embedded Frida gadgets — covering 12 known tools that represent the single largest cheating vector on Android.

## Requirements

### Requirement: Frida server detection via D-Bus protocol probe
The system SHALL probe all TCP ports for Frida's D-Bus protocol handshake, not only port 27042. The probe MUST send a bare D-Bus AUTH line and accept only the authentication server's fixed reply — a complete line `REJECTED <mechanism-list>\r\n` naming at least one standard mechanism (EXTERNAL / DBUS_COOKIE_SHA1 / ANONYMOUS) — enabling detection even when the port is changed via `-l` flag or when the binary is renamed by anti-detection forks (hluda, Florida, undetected-frida). frida-server hands inbound connections to the GDBus authentication state machine in both its GLib-era (≤16.x) and Efni-era (17.x) builds, so this reply is the same across versions; the mechanism names are protocol-level and cannot be renamed without breaking the fork's own clients (source-audited 2026-12-15: frida-forks/glib `gio/gdbusauth.c`, the revision Efni pins). A reply that merely contains the words EXTERNAL or ANONYMOUS MUST NOT match.

#### Scenario: Frida server detected via D-Bus on non-default port
- **WHEN** frida-server runs on port 30000 (renamed to hluda-server)
- **THEN** the D-Bus protocol probe identifies it as a Frida endpoint
- **平台门控（2026-11-10 审计）**：端口枚举源 /proc/net/tcp 自 API 28 起对未特权
  进程 EACCES（实测）——现代 Android 上多端口枚举不可达，探测实际收敛为默认端口
  27042 + 可读环境下（root/旧版本）的全端口。此为平台边界而非实现缺陷；
  改端口 Frida 的兜底覆盖依赖 C9 其余三防线（maps/线程名/RWX）
- **权限前提（2026-12-15 更正）**：回环 socket 同受 INTERNET 管辖——2026-12-14 之前 app 未声明
  该权限，本探测在设备上从未能建连（`Socket()` 构造即 EACCES），补声明后才第一次真正生效。
  候选端口上限 20 个，默认端口 MUST 恒排首位（截断不得挤掉它）。应答判据已按 frida 源码取证收紧
  （2026-12-15，见上）；本场景的设备实证仍待补（docs/DETECTION_ACCURACY.md）。

#### Scenario: No false positive on clean device
- **WHEN** no Frida instance is running
- **THEN** the D-Bus probe returns no match on any port
- **验证状态（2026-12-15）**：干净设备实证待补——含 API ≤27 上多端口枚举可达的环境；
  主机侧仅以回环假服务端固定了握手脚本（HTTP 应答 / 不应答 / 无监听均不产出）

### Requirement: Frida artifacts in memory maps
The system SHALL scan `/proc/self/maps` for Frida agent patterns: `frida-agent`, `linjector`, `frida-gadget`, and anonymous RWX pages with Frida-typical sizes. The system MUST also scan `/proc/self/task/*/comm` for thread names including `gum-js-loop`, `gmain`, and `pool-frida`.

#### Scenario: Frida gadget embedded in repackaged APK detected
- **WHEN** the app was repackaged with an embedded frida-gadget.so
- **THEN** maps scan identifies the gadget library

#### Scenario: Renamed fork partially detected
- **WHEN** hluda renames thread names and agent symbols
- **THEN** anonymous RWX page scan still identifies suspicious memory regions

### Requirement: Frida behavioral fingerprint
The system SHALL detect Frida via page-permission characteristics of the agent's injected memory (consecutive RWX pages with specific alignment patterns), even when all string artifacts are renamed. The system MUST NOT rely solely on string matching for conclusive detection.

#### Scenario: All strings renamed
- **WHEN** hluda renames every frida/gum/gadget string
- **THEN** page-permission characteristics still identify the agent

### Requirement: Il2Cpp hook detection
The system SHALL detect Unity Il2Cpp runtime tampering by checking for hook trampolines in the il2cpp domain resolver table and foreign code pages mapped near libil2cpp.so.

#### Scenario: Il2CppHookScripts injection detected
- **WHEN** a Frida script hooks Il2Cpp internal method resolution
- **THEN** foreign code pages near libil2cpp.so are identified
