# AGENTS.md

## Project

Detect-Any — Android environment integrity detection framework. Detects root frameworks, hook injection, Zygisk, attestation spoofing, virtual machines, emulators, dynamic instrumentation (Frida), screen sharing, and behavioral anomalies.

**License**: Apache 2.0 · **minSdk**: 24 (Android 7.0) · **targetSdk**: 35 · **ABIs**: arm64-v8a + armeabi-v7a · **Page size**: 16KB aligned

---

## Architecture

22 Gradle modules, all detection flows through a single pipeline:

```
Collector (C1-C12) → DetectionEngine (parallel) → RulesEngine → ScoreModel → ScanReport
```

### Core SPI (must not break)

```kotlin
// core/model/src/main/kotlin/.../Collector.kt
interface Collector {
    val id: CollectorId
    fun collect(input: ScanInput): CollectorResult  // MUST NOT throw
}

enum class CollectorId { C1_PATH .. C12_SCREEN_SHARE }
enum class Confidence { A(40), B(15), C(5) }
```

**Every detection item** implements `Collector`. No special paths. The `DetectionEngine` runs all collectors in parallel via `CompletableFuture` — total scan time = `max(individual collector)`, not sum.

### Module map

| Module | Role |
|---|---|
| `core/model` | Collector SPI, Finding, Confidence, ScanInput/Result |
| `core/engine` | Parallel orchestration, ScoreModel (A/B/C grading) |
| `core/rules` | JSON rule engine (hot-updatable), RuleSet definitions |
| `core/native-platform` | JNI: raw svc executor, ELF parser, syscall guard, probes |
| `collectors/fs-probe` | C1 paths + C2 mounts |
| `collectors/properties` | C3 system properties |
| `collectors/endpoints` | C4 network sockets (gated by ProbeCap) |
| `collectors/app-fingerprint` | C5 package + APK content fingerprint |
| `collectors/memory-map` | C6 maps/smaps/solist |
| `collectors/code-integrity` | C7 prologue/GOT verification |
| `collectors/behavior-probe` | C8 supercall/SELinux/ptrace/triple-diff |
| `collectors/instrument-probe` | C9 Frida (D-Bus/maps/threads/RWX) |
| `collectors/virtual-env` | C10 emulator/VM/sensors/GL |
| `collectors/behavior-check` | C11 VPN/proxy/accessibility/clock |
| `collectors/screen-share` | C12 scrcpy/ADB/remote desktop/overlay |
| `feature/attestation` | Key attestation + CRL + Play Integrity scaffold |
| `feature/report` | Report presenter, exporter, signature import |
| `data/signature` | Hot-updatable signature DB (ed25519 signed) |
| `compat/platform` | API 24-16 capability gating (ProbeCap) |
| `selfguard` | Anti-debug, repackaging detection, silent response |
| `app` | Compose UI + navigation (4 tabs: Scan/Threats/Capabilities/Settings) |
| `tools/sigdb` | Desktop-only CLI (not shipped): signs hot-update envelopes, builds the index, publishes to GitHub Release assets |

---

## Build & Test

```bash
./gradlew assembleDebug                        # Build debug APK
./gradlew $(grep -o 'include(":[^"]*")' settings.gradle.kts | sed 's/include("://;s/")//' | sed 's/$/:test/' | tr '\n' ' ')   # 全模块 host 测试（与 CI 同形的显式枚举；不带冒号的 `./gradlew test` 等价——2026-12-15 实测 336 例全过。⚠️ 带冒号的 `:test` 只匹配根项目且该任务不存在，会报错）
./gradlew :app:connectedDebugAndroidTest      # Device tests (26 per device)
./gradlew :app:verify16kAlignment             # 16KB page alignment gate (MUST pass)
./gradlew :app:lintDebug                      # Android Lint (NewApi=0 强制；2026-11-10 审计实证抓到 API 24-27 启动崩溃；2026-12-14 起 `lint.checkDependencies=true`——库模块的 error 同样拦门，此前采集器/attestation 库里的 NewApi 从不进报告)
```

**Prerequisites**: JDK 17+, Android SDK (API 35), NDK 25.2+, CMake 3.22+

**16KB gate**: Runs automatically after every `packageDebug`/`packageRelease`. Checks zipalign AND PT_LOAD p_align ≥ 16384 for every packaged .so. Build fails if any library violates.

---

## Code Conventions

### Detection items

1. **Implement `Collector` interface** — never bypass the pipeline
2. **Never throw from `collect()`** — return `BLOCKED` status instead
3. **Framework names go in signature DB** (`data/signature`), not in collector code
4. **Confidence levels are non-negotiable**:
   - A = physical invariant (single hit conclusive)
   - B = behavioral (needs 2 hits from different domains)
   - C = static trace (weight only, never conclusive alone)
5. **New framework = new DB entry, not new collector module**

### Native code (`core/native-platform/src/main/cpp/`)

- All raw syscalls go through the guard in `raw_syscalls.cpp` (whitelist-based)
- **Never** use "try and fallback" for syscalls — Android 8+ seccomp kills with SIGSYS
- Use `textRead()` (mprotect-based) for reading execute-only pages, not `memRead()`
- 16KB linker flags required: `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384`

### UI (`app/src/main/kotlin/`)

- Material 3 with dynamic color (Android 12+) / brand fallback
- 4-tab navigation: Scan / Threats / Capabilities / Settings
- Score gauge uses animated arc; confidence badges color-coded (强=red, 中=orange, 弱=gray)
- Report model is a direct translation of engine output (no transformation)

---

## Mandatory Verification Protocol

**Every new detection probe or modification to an existing probe MUST pass a clean emulator verification before commit.** No exceptions.

**常规真机基线（2026-12-21 起）** 固定为两台。探针、特征库或分级改动除干净模拟器验证外，必须用同版主包和测试包完成以下两项，均退出 0 才可提交。

- **Pixel 8** 用 `scripts/tp_certify.sh <serial>` 做真阳性（TP）核准，检查五项必检、分数和定性。
- **Redmi 13C 5G**（机型 `23124RN87C`）用 `scripts/fp_certify.sh <serial>` 做干净设备误报（FP）核准，检查 L1 输入源和 L2 机型基线。

Pixel 4、`2607DRA18C` 等保留为扩展回归设备，缺席不阻塞常规提交。新 A/B 级信号仍须满足多厂商专项验证要求。详见 `docs/FP_CERTIFICATION.md`。

### Procedure

```bash
# 1. Build
./gradlew :app:assembleDebug

# 2. Install on clean emulator
adb -s emulator-5554 install -r app/build/outputs/apk/debug/app-debug.apk

# 3. Run L2 full scan
#    v18 UI（2026-11-12）：分段选择器默认 L2 + "Start Scan" 主按钮；
#    点击坐标必须按 uiautomator dump 动态推导（勿硬编码——布局会再变），
#    或直接用 scripts/verify_v16_google_test_stack.sh 的 tap_by_text
adb -s emulator-5554 shell am force-stop com.detectany.app
adb -s emulator-5554 shell am start -n com.detectany.app/.MainActivity
sleep 3 && adb -s emulator-5554 shell uiautomator dump /sdcard/tap.xml
# 取 "Start Scan" 节点 bounds 中心 tap；sleep 10
adb -s emulator-5554 shell cat /sdcard/tap.xml   # 从中读 bounds 手动 tap

# 4. Check threats page — new probe MUST NOT produce findings
#    (only pre-existing emulator signals: qemu, sdk_gphone, ranchu, etc.)
#    同法取 "Threats" tab 节点中心 tap
adb -s emulator-5554 shell uiautomator dump /sdcard/verify.xml
adb -s emulator-5554 shell cat /sdcard/verify.xml
```

> **环境注意（2026-12-15 实测）**：
> ① Mac 接电池时空闲即睡，长跑的设备测试会被挂起数小时（`pmset -g log` 里能看到 Maintenance Sleep）——跑之前套 `caffeinate -i`。
> ② `detectany_demo` 的内存只有 1.5G，客体交换区开机十几分钟即打满，`lmkd` 会以「low on swap and thrashing」杀掉 GMS 和测试进程
> （instrumentation 只报 `Process crashed.`，crash 缓冲区里没有 tombstone）。读数异常或进程「崩溃」先查这条，再看代码。
> ③ 设备忙时墙钟量的是环境：`TimingProbeTest` 在最快一轮被 CPU 饿死（墙钟 > 进程 CPU 时间）时不判 L2 超线，只留告警
> （`DetectAnyTiming`）。要量时延，先重启模拟器再测。
> ④ 在设备上起过假服务做真阳性后，清理以**握手被拒**为准（如 `printf "\0AUTH\r\n" | nc -W 2 127.0.0.1 27042` 须 `Connection refused`），
> 不能用进程名 grep——`ps -A` 的进程名在行尾，`grep -c "nc "` 恒为 0。2026-12-16 `23124RN87C` 的干净态核准因此被残留的孤儿 `nc`
> （服务一次连接即退出）污染出一轮 `frida.dbus.port27042`(B)。
> ⑤ 脚本里变量一律写 `${VAR}`：macOS 自带的 bash 3.2 在 UTF-8 locale 下会把紧跟变量名的多字节字符（如 `$MODEL」`）
> 算进变量名，`set -u` 下即报 unbound variable——`fp_certify.sh`（11-16）、`tp_certify.sh`（12-16）两次踩中，`bash -n` 查不出来。

### Pass criteria

- Zero findings from the new probe on clean emulator
- Zero new HOOK/ROOT/INSTRUMENTATION findings
- Pre-existing emulator signals (qemu/sdk_gphone/ranchu/translator/swiftshader/ADB) unchanged
- Score change ≤ 0 (should not increase on clean device)

### If verification fails

1. Do NOT commit
2. Diagnose root cause (wrong base, control group missing, threshold too aggressive)
3. Fix, rebuild, re-verify
4. If the probe produces both true positive (on test device) and false positive (on emulator), add control group or differential baseline

---

## Critical Lessons (do not repeat)

### False positive history

| What happened | Root cause | Fix |
|---|---|---|
| C7 prologue 295 HOOK on clean devices | `locateOwnLib()` phdr voting selected wrong base for APK-embedded libs | Replaced with solist + symbol byte verification; verify-or-return-null |
| Timing side-channel on emulator | truncate vs ftruncate difference was path resolution cost, not supercall | Differential control group (newfstatat/fstat) proved no signal; disabled |
| `com.lucky.luckyclient` misidentified as Lucky Patcher | Name similarity; actually Luckin Coffee app | Verified DEX content before adding to signature DB |
| `ro.dalvik.vm.native.bridge=0` triggered detection | Default value on all devices | Added `valueContains` condition to property entries |
| 5 个 properties 主机单测 UnsatisfiedLinkError（被 -x 排除掩盖 2 天） | v6 把 PropJni.propGet 内联进纯 Kotlin 的 PropertyAnalyzer，破坏主机可测性；模块被排除后真回归无人察觉 | 2026-11-10 审计修复：native 直读改注入式（directRead 参数）；教训——**给模块加测试排除时要设定期复检点，排除不是永久豁免** |
| 干净华为真机 58 分误定性（PIF build_pair×3 B 级假阳性） | 华为出厂 bootimage.build.tags=dev-keys vs 主指纹 release-keys、bootimage fingerprint 为 generic_a15 模板、vendor.product.* 全空——六对成对属性全部存在 OEM 出厂合法不一致；原 B 级仅在 Pixel 验证属验证面不足 | 2026-11-11 修复：六对全部降 C（PIF 定性改由 verified_boot_lie A 级承担）；华为系统无障碍入白名单（distributedpasteboard 拖拽服务）。教训——**OEM 属性形态必须在多厂商矩阵验证后才能定 B 级** |
| 干净小米 Android 16 真机 98 分误定性（mount.overlay B×24 + mem.hidden_mapping B×12） | ① HyperOS 出厂用 overlayfs 定制 /product、/oem、/system 系目录，「fstype=overlay 即 B」未区分 OEM 形态；② C6 先读 maps 后读 solist，两快照之间 Adreno 图形栈 dlopen →「链表有 maps 无」竞态（diag 单独跑 uncovered=0 实证） | 2026-11-12 修复：① overlay 判定改 upperdir/workdir 含 /data/adb（模块物理指纹）才 B，OEM 定制区不产出、其余降 C；② solist 快移到 maps 快照之前（顺序方向决定竞态开闭，真抹除检测能力不变）；③ solist 输出改首个 allocatable 段真实映射地址。教训——**OEM 挂载形态必须矩阵验证后才能定 B；快照类交叉检查的读取顺序是正确性的一部分** |
| 热更新通道在设备上从未可用，而主机测试全绿 | `SignatureVerifier` 用 JCA 算法名查找（`KeyFactory.getInstance("Ed25519")`），Android 平台的 Conscrypt 没有 Ed25519——构造即抛 `NoSuchAlgorithmException`，被 `runCatching` 吞成「通道未配置」。主机全绿只因桌面 JDK 自带 SunEC。同批发现：C9 D-Bus 探测与 CRL 拉取因缺 `INTERNET` 在设备上从未执行过（回环 socket 同受该权限管辖），补权限后才首次生效 | 2026-12-15 修复：验签改 BouncyCastle 轻量 API + 设备测试 `SignatureVerifierDeviceTest`；纯 JVM 模块加 API 等级守卫 `JvmModuleApiGuardTest`（这些模块不过 Android lint）。教训——**主机单测通过 ≠ 设备上能跑：JCA 算法、JDK 类、权限都要有设备侧实证；新增权限会点亮此前恒失败的代码路径，须按探针变更做干净环境验证** |
| C9 D-Bus 读预算 5ms 在设备忙时漏掉多数应答（主机测试全绿） | 预算是按时延上限拍的，从没在负载下量过；同一台模拟器开机后的繁忙时段（交换区打满、`kswapd0` 活跃）回环 connect p99 104ms、read p99 286ms，5ms 只读到 43% 的应答。同批发现主机侧的「静默」假服务读到握手字节即关连接，等待成本从未被量过 | 2026-12-15 修复：等待预算改为总量 100ms 按候选端口数平摊（单端口下限 5ms）——等待只发生在端口开着却不应答时，干净设备零成本；假服务改为挂到对端关闭。2026-12-17 再由 100ms 提到 300ms，只为留余量（两段式要两步都等到，经 adb forward 量到应答离群值最大 262ms）——当天上午把一次冷启动首轮的漏报归到 100ms 预算上，下午被界面上的采集器状态推翻：那次是扫描撞引擎 10s 截止、C9 被整体置 Blocked。教训——**超时类参数必须在「设备忙」的状态下取数，安静时的命中率说明不了什么**；另一面——**归因也要在能区分机制的数据上做：一次时延贴线和一次漏报同时出现，不构成因果** |
| 干净 Redmi Note 17 Pro（`2607DRA18C`）`fp_certify.sh` 基线外 ×1（`automation.unknown.com.miui.screenshot` C） | MIUI 系统截图的无障碍服务（`/product/app/MIUIScreenshot`，SYSTEM 标志，平台签名）未入白名单——建基线时它没启用，启用后才暴露；与华为 distributedpasteboard（11-11）、小米 carlink（11-12）同源 | 2026-12-15 入白名单，重跑 PASS（36 分 / 8 条 = 基线）。教训——**OEM 无障碍白名单只覆盖「核准当时已启用」的服务；系统更新或用户开启新功能后会再触发，核准失败先看 L1 的「无障碍服务」信息项** |
| C9 frida 控制端点探针对**真实** frida-server 全漏（16.5.7 / 17.9.1 / 17.15.2 / 17.18.0 / 17.26.2），而清单里记的是「真阳性已实证」 | 判据「整行 `REJECTED <机制>`」是沿 `gdbusauth.c` 推出来的，漏了传输层：frida ≥16.5.7 的控制端点是 libsoup 上的 HTTP 服务，D-Bus 走 `/ws` 的 WebSocket，裸 TCP 对握手回 `HTTP/1.0 400`。此前的真阳性全是假服务，回的是按判据编的应答——证明的是「探针认得出这句话」，不是「真实目标会说这句话」 | 2026-12-16 P8 拿真实二进制逐版本握手后改两段式：握手回 HTTP 400 → 追加 `/ws` 升级，`101` + 规定的 `Sec-WebSocket-Accept` 才算；第一版在真机上仍漏——真实端点只在请求结束时回 400，第二版改为握手无应答就补发空行（分支 `fix/dbus-ws-transport`：P8 上对 17.26.2 / 17.18.0 / 17.15.2 / 17.9.1 命中；2026-12-17 干净模拟器验证通过——真实 17.26.2 5/5、旧式回归与四种阴性对照各 3/3、干净侧 10 轮 = 基线；`23124RN87C` 用最终包 PASS ×3；`2607DRA18C` 尚未用最终包复跑，2026-12-17 先并入 main）。教训——**假服务只能固定判据的实现，验证不了判据本身；端口 / 协议类探针的真阳性必须拿真实目标的二进制跑过一次才算数** |
| 以 root 在 P8 上跑 frida-server 16.5.7 做真阳性，system_server 两次 SIGSEGV（17:26、17:45，各触发一次软重启）；15:29 那次「卡死」同源，当时误记为「Play 商店更新会话卡住、无法归因」 | frida-server 会把 frida-agent 注入 system_server：tombstone 里故障线程在匿名页执行、空指针解引用，寄存器指向 `/memfd:frida-agent-64.so`。跑之前只想着「真实目标会不会应答」，没考虑它会在设备上做什么，也没先确认这台设备能不能接受软重启 | 设备上的临时文件全部清除，软重启后的 system_server / zygote 与全部进程无残留映射。规则——**真实 frida-server 只在可丢弃环境（模拟器 / 专用机）里跑；要在用户设备上跑，先说明可能导致软重启并取得同意** |

### Principle: false negatives are recoverable, false positives destroy trust

When uncertain about a detection signal's reliability:
- Demote to C-level (weight only)
- Add control group / baseline comparison
- Test on clean emulator AND clean real device before promoting to B or A

---

## Key Constraints

1. **minSdk 24**: No `statx`, no `memfd_create` bionic wrapper, no `getrandom` bionic wrapper, no `posix_spawn` — use `ProbeCap` gating and fallbacks
2. **16KB pages**: Android 15+ enforces; all native code must pass `verify16kAlignment`
3. **Parallel execution**: Collectors run concurrently; blocking in one collector delays the entire scan to `max()`
4. **APK-embedded native libs**: `extractNativeLibs=false` is the default; `locateOwnLib()` must handle this (solist approach, not maps phdr voting)
5. **Seccomp on Android 8+**: Unlisted syscalls get SIGSYS (process kill), not ENOSYS; all raw syscalls must go through the guard
6. **Conscrypt removed**: `conscrypt-android` 2.5.2 has 4KB-aligned .so; Android 7 TLS 1.3 uses GMS provider instead
7. **Platform JCA has no Ed25519**: never resolve Ed25519 by JCA algorithm name — it works on desktop JDK and throws `NoSuchAlgorithmException` on every Android device. Use the BouncyCastle lightweight API (`org.bouncycastle.math.ec.rfc8032.Ed25519`; bcprov is already a dependency of `data/signature`)
8. **Pure-JVM modules get no Android lint**: `core/*`, `data/*`, `feature/report`, `compat/platform` — JDK classes newer than API 24 (the JDK Base64 / `java.time` / `java.nio.file`) fail on device with `NoClassDefFoundError` and nothing reports it. `JvmModuleApiGuardTest` scans for them; keep the denylist current
9. **Loopback sockets need `INTERNET` too**: any probe that opens a `Socket` is dead code until the permission is declared — and adding the permission makes it live for the first time, which counts as a probe change under the verification protocol

---

## Signature Database

Versioned, ed25519-signed, hot-updatable. Current: **v19**.

```bash
# Location: data/signature/src/main/kotlin/.../BundledSignatureDb.kt
# Update flow: edit entries → bump version
# Verify: ./gradlew :data:signature:test :feature:report:test
# Hot update (no app release needed): scripts/sigdb.sh sign → PR → scripts/sigdb.sh publish
#   Envelopes live in db/ and are published to GitHub Release assets; the update URL baked into
#   the APK is releases/latest/download/index.json, so re-run publish after every app release.
#   The public key is db/pubkey.b64 (in the repo); the private key never enters the repo.
#   Channel live since 2026-12-15 (v20 bootstrap, no entry changes) — bundled v19 + hot updates.
#   Shipping in APKs since v0.4.3 (2026-12-16): release builds MUST pass
#   -PDA_SIGNATURE_PUBKEY_B64="$(cat db/pubkey.b64)" and -PDA_SIGNATURE_UPDATE_URL (docs/RUNBOOK.md), or the
#   released app has no channel.
#   Adding entries via hot update is still a signature-DB change: FP-certify first (docs/FP_CERTIFICATION.md).
```

**Note**: 测试动态取 `BundledSignatureDb.db.version`，**无需**随版本号手改测试文件（2026-11-12 实证——早前「tests hardcode version」的说法已过时）。

---

## Documentation

| Doc | |
|---|---|
| `docs/DETECTION_CATALOG.md` | All detection items with confidence levels |
| `docs/CHEATING_THREAT_MODEL.md` | Threat landscape (80+ tools across 11 domains) |
| `docs/COVERAGE_ANALYSIS.md` | Coverage matrix (install/runtime/intrusion × 4 dimensions) |
| `docs/CAPABILITY_BOUNDARIES.md` | What we explicitly don't promise |
| `docs/REGRESSION.md` | Device test data, timing benchmarks |
| `docs/RUNBOOK.md` | Ops, hot-update, release checklist, troubleshooting |
| `openspec/specs/` | 10 capability behavior contracts (54 requirements) |

---

## Known Limitations (documented, not bugs)

- **KPM (Kernel Patch Module)**: Not detectable from userspace
- **Cloud phones (real-peripheral passthrough)**: 高端云手机直通真实传感器/电池时客户端仅剩单点信号；云手机例外要求 `sim.all_absent` C、电池指定 C、`emulator.sensors_absent` C 三组同时存在，传感器节律 B 不能替代传感器缺失；真实硬件直通仍需服务端
- **Deep hiding (susfs + manager uninstall)**: ✅ 已穿透（v5/v6，P8 实证）——verified boot 矛盾（A）+ zygisk 残留属性（B）双信号；残余边界：自定义 resetprop 全擦除 profile 只剩行为面
- **EasyClick custom packages**: Random package names defeat signature scanning
- **NeoZygisk ≥10-30**: ptrace residue being neutralized
