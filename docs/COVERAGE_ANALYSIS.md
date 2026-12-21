# 检测覆盖度分析：三层面 × 四维度交叉矩阵

> 2026-11-09 全量盘点（晚间修订：G1-G3 补齐 + 特征库 v5→v7 TOP 10 穿透后）。
> 基于代码实际实现（非 spec 理想态）。

---

## 总览

| 维度 | 覆盖率 | 说明 |
|---|---|---|
| **安装层** | **████████░░ 80%** | G3/v7 补齐 Frida 路径 + 7 框架模块目录；定制包名/免安装仍是盲区 |
| **运行层** | **█████████░ 88%** | G1 速度篡改 + 云手机 C 级合围共振（第四批）；内存编辑器扫描行为仍不可观测 |
| **入侵层** | **█████████░ 92%** | 指令级完整性 + 三路 diff + 自保护是核心强项（未变） |
| **设备完整性** | **█████████░ 88%** | G2 四维交叉 + 云手机虚拟外设形态可检（真实直通仍边界）；定制 ROM/OEM 基线缺 |
| **Root 状态** | **██████████ 98%** | TOP 10 全覆盖 + 深度隐藏穿透（v5/v6/v7）；KPM 是唯一边界 |
| **姿态** | **█████████░ 85%** | SIM 三信号/电池三矛盾/地理三方/全局代理/VPN owner/速度/录制已实现；GPS 运行时（需权限不做）、输入行为 G6 待补 |

---

## 一、三层面交叉分析

### 层面 1：安装（工具已安装但未运行）

| 检测面 | 已覆盖 | 采集器 | 缺口 |
|---|---|---|---|
| **Root 管理器** | Magisk / KSU / KSU-Next / SukiSU / APatch 包名 | C5 | ✅ 完整 |
| **作弊工具** | GameGuardian / Lucky Patcher / 烧饼 / 葫芦侠 / 八门 | **非特征库路线（2026-11-12 审计修正）**：GG 随机包名重装是原生功能，包名特征结构性失效；Lucky Patcher/烧饼等非 GitHub 分发、包名未实证不入库（防 Luckin-Coffee 式误报） | 行为面兜底：clock drift / TracerPid / overlay；EasyClick 自定义包名同为已知边界 |
| **注入框架** | LSPosed / Vector / TrustMeAlready / NeoZygisk / NyaZygisk | C5 特征库 | ✅ Frida server 已入库（v4，B 级 4 条路径）|
| **远程桌面** | AnyDesk / TeamViewer×3 / AirDroid×2 / Vysor / ChromeRemote | C12 包指纹 | ✅ 完整 |
| **文件路径** | /system/bin/su / /data/adb/{ksu,ap,apd,kpm,ksud,rezygisk,lspd,tricky_store,pif.json} + 7 框架模块目录 | C1 特征库 v7 | ✅ v7 补齐（28 条）|
| **虚拟机/多开** | VMOS×3 变体 / Dual Space / Parallel Space×2 / **v19：光速(VPhoneOS) / X8 Sandbox / F1 VM / Virtual Master**（四族包名经 Play/官网实证，2026-11-17 入库） | C5 特征库 + C10 多开三防线（clone_user/uid 错位/路径） | Taichi/SandVXposed 包名待实证；第三方容器的 uid 错位 TP 待容器实测 |
| **重打包** | APK 签名钉住（A 级） | SelfGuard | ✅ 完整 |

**安装层盲区**：
1. **免安装工具的改名部署**：Frida server 常见路径（`/data/local/tmp` 等 4 条）已入 v4 特征库（B 级），但二进制改名/移至任意路径即绕过路径特征——运行层三防线（RWX/匿名映射/线程名）兜底
2. **自定义包名**：EasyClick 脚本打包为完全自定义的包名/图标
3. **重命名版**：GameGuardian VIP 支持随机化包名（11-12 审计：包名路线结构性失效）
4. **云手机控制端**：安装在 PC 端，设备上无痕迹

---

### 层面 2：运行（工具正在运行）

| 检测面 | 已覆盖 | 采集器 | 缺口 |
|---|---|---|---|
| **Root supercall** | KSU reboot 双魔数 / APatch syscall45 / 旧 prctl | C8 | ✅ 核心 |
| **SELinux 语义** | magisk / ksu_file / lsposed 域存在性探测 | C8 | ✅ |
| **Frida 运行时** | maps 字符串 / 线程名 / RWX 页 / D-Bus 协议 | C9 | hluda 字符串全部改名时仅剩 RWX + D-Bus |
| **scrcpy 运行时** | unix socket `scrcpy_` / HID 设备名 / ADB 会话 / **虚拟显示器四防线（virtual-display-detect）** | C12 | ~~`--new-display` 虚拟显示器不可见~~ → **2026-11-19 关闭**：`screenshare.virtual_display_*` 三条（枚举+分类+复合 B），真值见 docs/calibration/virtual-displays.md |
| **挂载伪装** | overlay 检测 / fstype 交叉 / too-clean + st_dev（P2-2 已接线，机型基线渐进生效——现有 TAS-AL00/Pixel 8 两点） | C2 | susfs v2.x 用户态 umount 一致化（降权）|
| **内存注入** | maps 注入 memfd / known_path / hidden_mapping / RWX 自探针 | C6 | NyaZygisk 双隐藏（maps + solist）|
| **无障碍自动化** | 已知自动化包 B 级 / 未知 C 级（白名单制） | C11 | 未知服务不参与定性（TalkBack 白名单）|
| **VPN/代理** | TRANSPORT_VPN / proxyHost | C11 | ✅（均 C 级）|
| **NativeBridge** | NativeBridgeError() 粘滞标志 | C8 | ✅ |
| **ptrace 残留** | PTRACE_GETEVENTMSG 父进程 | C8 | NeoZygisk ≥10-30 已清除 |

**运行层盲区**：
1. **内存编辑器扫描行为**：GameGuardian 读取 `/proc/pid/mem` 的行为本身不可从被读进程检测
2. **脚本引擎运行**：AutoX.js/EasyClick 运行时无进程特征（在自身 JVM 中执行）——G6 输入事件行为分析是对抗此盲区（含 HID 硬件输入）的唯一客户端手段，未实现
3. **云手机**：真实 ARM 芯片 + 真实传感器，客户端静态检测全部失效
（原第 2 条「速度篡改已 spec 未实现」已过时——G1 `speedhack.clock_drift` 于 2026-11-09 落地，2026-11-18 复核删除）

---

### 层面 3：入侵（正在入侵/修改目标进程）

| 检测面 | 已覆盖 | 采集器 | 缺口 |
|---|---|---|---|
| **指令级完整性** | 自身 JNI 入口 prologue 内存 vs 磁盘（**A 级**） | C7 | ✅ 核心强项 |
| **GOT/PLT 完整性** | 槽位解析地址 vs 磁盘期望（排除 IFUNC）（**A 级**） | C7 | ✅ |
| **三路调用 diff** | Java / libc / 裸 svc 结果不一致（**A 级**物理不变量） | C8+C1 | ✅ |
| **Maps 篡改** | RWX 自探针：自建可执行映射不可见 = maps 被 hook（**A 级**） | C6 | ✅ |
| **自身签名** | APK 签名摘要 XOR 分散常量（**A 级**） | SelfGuard | ✅ |
| **DEX CRC** | classes.dex CRC32 校验（B 级） | SelfGuard | ✅ |
| **反调试** | TracerPid + 子进程 PTRACE_ATTACH | SelfGuard | ✅ |
| **重打包检测** | 签名不匹配 = repackaged（A 级） | SelfGuard | ✅ |

**入侵层优势**：这是我们的**最强领域**——全部基于物理不变量（指令字节、syscall 行为、内存布局），不可通过重命名/配置绕过。2026-11-06 Pixel 8 真机实证：作弊环境定向 hook 了全部 5 个检测器 JNI 入口，但 prologue 字节比对仍然检出。

---

## 二、四维度分析

### 维度 A：设备完整性 / 真实性

| 子维度 | 检测方法 | 覆盖 | 缺口 |
|---|---|---|---|
| **模拟器检测** | Build 属性 × 9 模式 / qemu=1 / 硬件节点 × 6 / CPU 架构交叉 | ✅ **A 级** | GL 渲染器未实现 |
| **硬件证明** | Key attestation 双根 / RKP-only / CRL / appKey 绑定 | ✅ **A 级** | Play Integrity 服务端未接入 |
| **定制 ROM** | test-keys / Build.FINGERPRINT vs 基线 | ⬜ **B 级** | 无 OEM 基线数据库 |
| **PIF 伪装** | 成对属性交叉（ro.build vs ro.bootimage） | ✅ **B 级** | 用户可自定义覆盖 |
| **云手机** | — | ⛔ | 客户端不可检测（真实硬件）|
| **设备身份** | IMEI/序列号验证 | ⛔ | 需服务端设备数据库 |
| **摄像头伪造** | 虚拟摄像头应用/模块包指纹（v9） | ✅ C 级（安装层） | Camera2 特征异常探测 FP 高，待 G7 基线 |
| **设备身份伪造** | ID 伪造工具包指纹（v9/v10）+ PIF 属性交叉 + verified boot 矛盾 | ✅ 多路 | 他进程 ID 欺骗不可观测（物理边界） |
| **Work Profile** | userId ≥ 10 排除 | ✅ 边界处理 | — |

### 维度 B：Root 状态

| 子维度 | 检测方法 | 覆盖 | 缺口 |
|---|---|---|---|
| **Magisk** | 包名 + mount + 属性 + st_dev + SELinux + /debug_ramdisk | ✅ **多路** | — |
| **KernelSU** | supercall + 包名 + ksud + /proc/modules + 基线 | ✅ **多路** | — |
| **KSU-Next/SukiSU** | 包名 + spoofed 内容指纹 | ✅ | — |
| **APatch** | 管理器指纹、路径、受授权限制的 supercall | 安装态已验证，运行态待验证 | 2026-12-21 Pixel 8 已确认守护进程运行。两轮历史记录无 HELLO 命中，两轮新诊断均为 NO_MATCH，通道可用性未核实，见 REGRESSION E-003、E-007 |
| **隐藏栈 susfs** | fstype 交叉 + 三路 diff + too-clean（机型命中时）；另有 fs.susfs，但 API 29+ 平台禁读 `/proc/filesystems`（见 DETECTION_ACCURACY 第三节） | ⬜ **降权** | v2.x 用户态 umount 一致化 |
| **Shamiko** | too-clean + anti_detect | ⬜ **间接** | 无直接特征 |
| **KPM** | — | ⛔ | **物理不可检测**（内核态，唯一边界）|

### 维度 C：姿态（当前使用状态）

| 子维度 | 检测方法 | 覆盖 | 缺口 |
|---|---|---|---|
| **VPN** | TRANSPORT_VPN | ✅ C 级 | 企业 VPN 误报已校准 |
| **代理** | proxyHost | ✅ C 级 | — |
| **无障碍** | 枚举 + 白名单 + 已知自动化 B 级 | ✅ | — |
| **ADB 调试** | ADB_ENABLED + USB + 前台 三条件 | ✅ B/C 分级 | — |
| **屏幕共享** | scrcpy socket + HID | ✅ **A 级** | `--new-display` 模式不可见 |
| **远程桌面** | 包指纹 + 无障碍双信号 | ✅ B/C 分级 | — |
| **速度篡改** | BOOTTIME vs MONOTONIC 时钟一致性 | ✅ B 级 | — |
| **GPS 伪造** | 伪造定位应用包指纹（v8） | ✅ C 级（安装层） | 运行时 mock 判定需定位权限，不申请 |
| **输入模式** | — | ⛔ | 触摸事件行为分析未实现 |
| **屏幕录制** | API 34+ 系统录屏回调（B）+ 录屏应用指纹（C） | ✅ | 仅覆盖状态栏指示器语义的录制 |

### 维度 D：自身防护

| 子维度 | 覆盖 | 说明 |
|---|---|---|
| 签名完整性 | ✅ A 级 | XOR 分散常量 + 常数时间比较 |
| 代码完整性 | ✅ A 级 | prologue 字节比对 |
| 反调试 | ✅ B 级 | TracerPid + 子进程反查 |
| 静默响应 | ✅ | 不崩溃不弹窗 + 延迟回调 |
| 混淆 | ✅ | 2026-11-16 R8 校准完成：proguardFiles 接线修复（原裸奔）+ 校准规则；minified release ≡ debug ≡ 基线（Redmi 实测 36 分/8 findings 一致），L3 attestation 真机通过 |

---

## 三、覆盖度热力图

> 2026-11-18 修订：原图滞后于同文「已关闭缺口」表（G1/G3 落地、v4-v19 特征库、11-12 作弊工具包名审计），本图已随实态刷新。

```
                    安装    运行    入侵
                  ┌───────┬───────┬───────┐
  Root 管理器     │  ██   │  ██   │  ██   │ ← 全覆盖
  注入框架        │  ██   │  ██   │  ██   │ ← 全覆盖
  Frida          │  ██   │  ██   │  ██   │ ← G3/v4 补齐 server 路径（B 级×4）；改名部署由运行层三防线承担
  作弊工具        │  ░░   │  ▓▓   │  ░░   │ ← 包名路线结构性失效（11-12 审计：GG 随机包名原生功能）；仅行为面兜底（时钟/TracerPid/overlay）
  虚拟机/模拟器   │  ▓▓   │  ██   │  —    │ ← v19 后仅剩 Taichi/SandVXposed 等待包名实证
  远程桌面        │  ██   │  ██   │  —    │
  屏幕共享        │  —    │  ██   │  —    │
  网络劫持        │  —    │  ▓▓   │  ░░   │ ← 运行时 C 级/入侵无
  速度篡改        │  —    │  ██   │  —    │ ← G1 已落地（B 级时钟一致性）；自身进程被 hook 由注入检测面承担
  内存编辑器      │  ░░   │  ░░   │  ░░   │ ← 包名失效 + 运行时扫描行为不可观测（仅间接信号）
  自身防护        │  ██   │  ██   │  ██   │ ← 全覆盖
  证明伪造        │  —    │  —    │  ██   │ ← 入侵层强
                  └───────┴───────┴───────┘
  ██ = A/B 级覆盖  ▓▓ = C 级/部分  ░░ = 未实现/缺口
```

---

## ⓪ 能力断链记录（2026-11-10 审计发现）

**attestation 域已接线（P2-1，2026-11-11）**：C13 采集器接入 L3 档（3000→5000ms 预算
+ executor 超时重建加固），challenge 每调用新生（echo 回显证明链为本调用现铸）。已验证：
模拟器 L3=76（空锚诚实降级路径）；华为真 Keymaster 首跑 keygen 21ms 成功但 service.run
超预算（app 进程特有挂起，cleanup deleteEntry 假说，见 REGRESSION）——按设计降级不误报。
**残余待办**：① Google 双根证书装配（当前空锚 → 一切 Rejected）；② 华为 KeyStore
挂起根因深查。

---

## 四、关键缺口排序

### ✅ 2026-11-09 已关闭的缺口

| # | 缺口 | 落地 |
|---|---|---|
| G1 | 速度篡改检测 | `speedhack.clock_drift`（BOOTTIME vs MONOTONIC，500ms 窗口，B 级）|
| G2 | GL 渲染器指纹 | `virtual.gl_renderer`（SwiftShader C 级，calibration #6）|
| G3 | Frida server 路径 | 特征库 v4：frida-server/hluda/florida/gadget 4 条 B 级 |
| — | 深度隐藏穿透 | v5 zygisk.denylists 残留（B）+ v6 verified boot 矛盾（A），P8 深隐藏实证 50 分检出。v7 的 fs.susfs（B）不参与：`/proc/filesystems` 在 API 29+ 对不可信应用不可读（2026-12-15 更正，此前把它列为该次检出的依据） |
| — | 其余 TOP 10 残留 | v7：7 框架模块目录 + ksud/apd/kpm + LSPatch/MagiskDelta 包指纹 |
| — | GPS/摄像头/设备伪造 | v8-v10：fakegps + fakecamera（DRVCAM 实机正向验证）+ deviceidchanger + virtualnet + screenrecorder |
| — | **scrcpy `--new-display` 虚拟显示器**（2026-11-19） | C12 四防线：DisplayManager 枚举 + 五类分类（shell-owned/container/legit-cast-oem/dev-simulate/unknown）+ 复合 B（shell 屏 × ADB 姿态）；干净模拟器零 FP + 活 scrcpy 会话设备级 TP 双验证（VirtualDisplayTpTest） |

### 🔴 P0 — 影响核心检测完整性

| # | 缺口 | 影响 | 建议 |
|---|---|---|---|
| G8 | **干净真机基线验证** | v5/v6 的属性残留信号仅在模拟器验证过干净性，未在干净真机回归 | 找一台未 root 真机跑全量扫描建立基线 |

### 🟡 P1 — 提升覆盖面

| # | 缺口 | 影响 |
|---|---|---|
| G6 | 输入事件行为分析 | 自动化机器人不可见（需持续监听） |
| G7 | OEM 基线数据库 | 定制 ROM 检测 + Camera2 特征异常探测共同依赖 |

### 🟢 P2 — 已知边界（不可客户端检测）

| # | 缺口 | 原因 |
|---|---|---|
| B1 | KPM 内核补丁模块 | 用户态无观测接口 |
| B2 | 云手机 | 真实 ARM 硬件 + 真实传感器 |
| B3 | EasyClick 自定义包名 | 包名完全随机化 |
| B4 | NeoZygisk ptrace 残留清除 | 2026-10-30 起主动清除 |
| B5 | 定制 ROM 指纹 | 需服务端 OEM 基线库 |
| B6 | RAT 形态识别（BTMOB 类：无障碍+隐藏图标+非系统三特征） | 包可见性壁垒——已启用的无障碍服务包对未声明 queries 的应用不可见（2026-11-10 实证：服务真绑定后 getPackageInfo 仍 NameNotFoundException）；破局需 QUERY_ALL_PACKAGES 与 specs 冲突。BTMOB 无公开包名（构建器随机化+动态拉取目标），C2 网络 IOC 检测受 /proc/net/tcp EACCES 限制。现有命中面仅：非白名单无障碍 C 级 + overlay/ADB 辅助信号 |
