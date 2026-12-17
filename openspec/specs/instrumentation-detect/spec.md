# instrumentation-detect Specification

## Purpose

Detect Frida-family dynamic instrumentation frameworks (all variants including anti-detection forks), objection toolkits, and embedded Frida gadgets — covering 12 known tools that represent the single largest cheating vector on Android.

## Requirements

### Requirement: Frida server detection via D-Bus protocol probe
The system SHALL probe the default port (27042) plus every TCP port it can enumerate for Frida's control endpoint. The probe MUST send a bare D-Bus AUTH line and accept a port only on one of two fixed replies: (a) the legacy D-Bus authentication server's reply — a complete line `REJECTED <mechanism-list>\r\n` naming at least one standard mechanism (EXTERNAL / DBUS_COOKIE_SHA1 / ANONYMOUS) — the raw-D-Bus transport of older frida builds (no sample verified); or (b) for frida ≥ 16.5.7, where the control endpoint is an HTTP service and D-Bus runs over a `/ws` WebSocket: the endpoint stays silent on a bare handshake (its HTTP parser waits for the end of the request head), so the probe MUST complete the request with an empty line and accept the resulting HTTP 400 only after a second connection successfully upgrades `GET /ws` — status 101 with `Sec-WebSocket-Accept` equal to the RFC 6455 response for the probe's fixed key. Mechanism names and the WebSocket accept computation are protocol-level; a fork cannot rename them without breaking its own clients. A reply that merely contains the words EXTERNAL or ANONYMOUS, or a bare HTTP 400 without the `/ws` upgrade, MUST NOT match.

#### Scenario: Frida server detected on the default port
- **WHEN** frida-server 17.26.2 listens on 127.0.0.1:27042
- **THEN** the probe completes the handshake with an empty line, answers the HTTP 400 with the `/ws` upgrade and reports frida.dbus.port27042

#### Scenario: Ordinary loopback HTTP service is not reported
- **WHEN** a loopback service on 27042 answers every request with HTTP 400 and does not upgrade `/ws`
- **THEN** the probe reports nothing

#### Scenario: Frida server detected via D-Bus on non-default port
- **WHEN** frida-server runs on port 30000 (renamed to hluda-server)
- **THEN** the D-Bus protocol probe identifies it as a Frida endpoint
- **平台门控（2026-11-10 审计）**：端口枚举源 /proc/net/tcp 自 API 28 起对未特权
  进程 EACCES（实测）——现代 Android 上多端口枚举不可达，探测实际收敛为默认端口
  27042 + 可读环境下（root/旧版本）的全端口。此为平台边界而非实现缺陷；
  改端口 Frida 的兜底覆盖依赖 C9 其余三防线（maps/线程名/RWX）
- **权限前提（2026-12-15 更正）**：回环 socket 同受 INTERNET 管辖——2026-12-14 之前 app 未声明
  该权限，本探测在设备上从未能建连（`Socket()` 构造即 EACCES），补声明后才第一次真正生效。
  候选端口上限 20 个，默认端口 MUST 恒排首位（截断不得挤掉它）。应答判据 2026-12-15 按源码取证收紧为整行
  `REJECTED`，2026-12-16 按真实 frida-server 的传输修订为两段（见上）：只认 `REJECTED` 的判据在 P8 上对
  16.5.7 / 17.9.1 / 17.15.2 / 17.18.0 / 17.26.2 全漏——控制端口是 HTTP 服务（libsoup），对握手回 `HTTP/1.0 400`，
  D-Bus 走 `/ws` 的 WebSocket。设备实证见 docs/DETECTION_ACCURACY.md。
- **等待预算（2026-12-15 按负载实测重定）**：单个候选端口的连接 / 读超时 = 总预算 100ms ÷ 候选数，
  下限 5ms。等待只发生在端口开着却不应答时——原值每端口 5ms 是按时延上限拍的，模拟器开机后的
  繁忙时段同一个握手只读到 43% 的应答。现代设备候选只有默认端口，干净设备零成本；候选满额时
  逐端口仍是 5ms，总等待上限不超过 max(预算, 5ms × 候选数)

#### Scenario: No false positive on clean device
- **WHEN** no Frida instance is running
- **THEN** the D-Bus probe returns no match on any port
- **验证状态（2026-12-15）**：✅ 干净模拟器（API 35，UI 全扫 + instrumented 多轮）与干净真机 2607DRA18C
  （`fp_certify.sh` PASS）零产出；真静默监听（连着不应答）不产出，代价 = 预算；主机侧以回环假服务端
  固定了握手脚本（HTTP 应答 / 静默 / 无监听均不产出）。⚠️ API ≤27 上多端口枚举可达的环境仍待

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
