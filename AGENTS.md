# AGENTS.md

## Project

Detect-Any — Android environment integrity detection framework. Detects root frameworks, hook injection, Zygisk, attestation spoofing, virtual machines, emulators, dynamic instrumentation (Frida), screen sharing, and behavioral anomalies.

**License**: Apache 2.0 · **minSdk**: 24 (Android 7.0) · **targetSdk**: 35 · **ABIs**: arm64-v8a + armeabi-v7a · **Page size**: 16KB aligned

---

## Architecture

21 Gradle modules, all detection flows through a single pipeline:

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

---

## Build & Test

```bash
./gradlew assembleDebug                        # Build debug APK
./gradlew $(grep -o 'include(":[^"]*")' settings.gradle.kts | sed 's/include("://;s/")//' | sed 's/$/:test/' | tr '\n' ' ')   # 全模块 host 测试（与 CI 同形的显式枚举；不带冒号的 `./gradlew test` 等价——2026-12-15 实测 336 例全过。⚠️ 带冒号的 `:test` 只匹配根项目且该任务不存在，会报错）
./gradlew :app:connectedDebugAndroidTest      # Device tests (23 per device)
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

**FP 核准（2026-11-13 起）**：探针/特征库/分级改动，除模拟器验证外还必须在**全矩阵干净真机**上各跑一次 `scripts/fp_certify.sh <serial>`（L1 输入源核验 + L2 全扫 + 机型基线 diff），**PASS 才可 commit**。新机型无基线时走 `--new` 引导人工定级。方法论与门槛：`docs/FP_CERTIFICATION.md`。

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

Versioned, ed25519-signed, hot-updatable. Current: **v17**.

```bash
# Location: data/signature/src/main/kotlin/.../BundledSignatureDb.kt
# Update flow: edit entries → bump version
# Verify: ./gradlew :data:signature:test :feature:report:test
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
- **Cloud phones (real-peripheral passthrough)**: 高端云手机直通真实传感器/电池时客户端仅剩单点信号；虚拟外设形态可由 C 级合围共振定性（sensor rhythm B + battery cross-layer + SIM absent，引擎规则 ≥3 即定性）；真实硬件直通仍需服务端
- **Deep hiding (susfs + manager uninstall)**: ✅ 已穿透（v5/v6，P8 实证）——verified boot 矛盾（A）+ zygisk 残留属性（B）双信号；残余边界：自定义 resetprop 全擦除 profile 只剩行为面
- **EasyClick custom packages**: Random package names defeat signature scanning
- **NeoZygisk ≥10-30**: ptrace residue being neutralized
