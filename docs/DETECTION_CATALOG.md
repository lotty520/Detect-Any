# Detect-Any 监测项总目录

> v0.5.0 的实际采集路径、特征来源、分级与判定位置见 `docs/NATIVE_AUDIT.md` 和逐项清单 `docs/NATIVE_AUDIT.csv`。下文保留历史快照，各期数量和旧 ID 不宜直接相加。

> 数据来源：2026-11-06 三路全网复核 + 实机验证。
> 每项标注：能力域 / 置信级 / 数据源（内置特征库或代码内联）/ 状态。

---

## 总览

| 维度 | 数量 |
|---|---|
| 覆盖框架 | 19 个（含分叉/继任者） |
| 能力域 | 7 个 |
| 特征库条目（可热更新） | 30 条 |
| 代码内联检测项 | 40+ 条（SIM/电池/地理/传感器节律/云手机共振等 2026-11-10 扩展） |
| 规则 | 20 条 |
| **总计监测项** | **90+ 项**（特征库 v19 74 条 + 行为/完整性/自保护内联探测） |

---

## 一、文件与挂载环境（C1 路径探测 + C2 挂载取证）

### C1 特征路径（特征库 v17 · 33 条；下表为 v3 时期基线，后续增量见 git 历史）

| ID | 路径 | 框架 | 置信 |
|---|---|---|---|
| path.debug_ramdisk.magisk | /debug_ramdisk/.magisk/socket | magisk | C |
| path.zygisk.monitor | /debug_ramdisk/zygisk/monitor.sock | zygisknext | C |
| path.zygisk.zygisk | /debug_ramdisk/zygisk/zygisk.sock | zygisknext | C |
| path.zygisk.dev_cp64 | /dev/zygisk/cp64.sock | zygisknext | C |
| path.zygisk.dev_cp32 | /dev/zygisk/cp32.sock | zygisknext | C |
| path.rezygisk.dir | /data/adb/rezygisk | rezygisk | C |
| path.ksu.modules | /data/adb/ksu | ksu | C |
| path.apatch.ap | /data/adb/ap | apatch | C |
| path.riru.dir | /data/adb/riru | — (存量) | C |
| path.su.system | /system/bin/su | — | C |
| path.su.system_xbin | /system/xbin/su | — | C |
| path.su.sbin | /sbin/su | — | C |

### C1 三路一致性（代码内联 · 2 类）

| 检测项 | 说明 | 置信 |
|---|---|---|
| triple.svc_libc.* | svc vs libc 层间不一致 = hook 证据 | **A** |
| triple.java_native.* | Java API vs native 不一致 | B |

### C2 挂载取证（代码内联 · 6 类）

| 检测项 | 说明 | 置信 |
|---|---|---|
| mount.overlay.* | overlay 挂载条目（模块挂载形态） | B |
| mount.source_magisk | 挂载 source 含 magisk | C |
| mount.debug_ramdisk | /debug_ramdisk/.magisk* 子路径挂载 | C |
| mount.too_clean ⚠️未接线（无机型基线数据，2026-11-10 审计） | 挂载条目数显著低于同机型基线（隐藏栈） | B |
| mount.stdev_deviation.* | st_dev 四路采样与基线不符（PayPal 向量） | **A** |
| mount.fstype_cross.* | mountinfo fstype vs statfs f_type 不一致（susfs） | B ⬇（降权：v2.x umount 一致化） |

---

## 二、系统属性一致性（C3 属性快照）

### 特征库条目（5 条）

| ID | 前缀 | 值条件 | 框架 | 置信 |
|---|---|---|---|---|
| prop.init_svc_magisk | init.svc.magisk | — | magisk | C |
| prop.riru_bridge | ro.dalvik.vm.native.bridge | 含 libriruloader | — | C |
| prop.zygisk_denylists | ro.zygisk.denylists | — | zygisknext | B |
| prop.magisk_version | ro.magisk.version | — | magisk | B |
| prop.kcmdline_loaded | kcmdline.loaded | — | — | C |

### 代码内联（3 类）

| 检测项 | 说明 | 置信 |
|---|---|---|
| prop.debuggable | ro.debuggable=1 | C |
| prop.test_keys | ro.build.tags 含 test-keys | C |
| prop.build_pair.* | Build 侧 vs bootimage 镜像侧成对属性不一致（PIF） | B |
| prop.build_pair.model/device/brand ★v13 | ro.product.* vs ro.vendor.product.*（vendor 分区侧副本，改机常漏改） | B |
| prop.area_anomaly.* | /dev/__properties__/ 文件不可读或 size=0（resetprop 痕迹） | B |

---

## 三、网络与端点（C4）

### 特征库条目（6 条）

| ID | 名称 | 框架 | 置信 |
|---|---|---|---|
| sock.ksud | ksud（抽象 socket） | ksu | C |
| sock.zygiskd | zygiskd | zygisknext | C |
| sock.zygiskd64 | zygiskd64 | zygisknext | C |
| sock.lsposed | lsposed | lsposed | C |
| sock.fs.zygisk_monitor | /debug_ramdisk/zygisk/monitor.sock | zygisknext | C |
| sock.fs.magisk_socket | /debug_ramdisk/.magisk/socket | magisk | C |

> C4 受 ProbeCap 门控：Android 10+ /proc/net/unix EACCES → 自动降级（不误报）

---

## 四、应用与包指纹（C5）

### 特征库条目（29 条 · v19）

| ID | 候选包名 | DEX 探针（any 命中） | 框架 | 置信 |
|---|---|---|---|---|
| app.magisk | com.topjohnwu.magisk | libmagisk, magiskinit, magiskpolicy | magisk | B |
| app.ksu | me.weishu.kernelsu(+.pr) | ksu_driver, KernelSU | ksu | B |
| app.ksunext | com.rifsxd.ksunext | rifsxd, KernelSU | ksunext | B |
| app.sukisu | com.sukisu.ultra 等 3 变体 | sukisu, KernelSU | sukisu | B |
| app.apatch | me.bmax.apatch | superkey, KernelPatch | apatch | B |
| app.trustmealready | mfsx.xposed.trustmealready | —（混淆，纯包名） | trustmealready | C |
| app.zygiskdetect | com.example.zygiskdetect | zygisk, ZygiskDetect | zygiskdetect | B |
| **app.vector** ★新 | org.lsposed.vector | Vector, lsposed | vector | B |
| **app.neozygisk** ★新 | moe.neozygisk | NeoZygisk, zygiskd | neozygisk | B |
| **app.nyazygisk** ★新 | nk.be.nyazygisk | NyaZygisk, zygiskd | nyazygisk | B |
| **app.magiskdelta** ★v7 | io.github.huskydg.magisk | huskydg, Magisk | magisk | B |
| **app.lspatch** ★v7 | org.lsposed.lspatch | LSPatch, metaloader | lspatch | B |
| **app.fakegps** ★v8 | com.lexa.fakegps 等 3 变体 | —（纯包名） | fakegps | C |
| **app.fakecamera** ★v9 | com.droidrooter.virtualcamera, com.adriangl.pict2cam | —（纯包名） | fakecamera | C |
| **app.deviceidchanger** ★v9 | com.aksym.androiddeviceidchanger | —（纯包名） | deviceidchanger | C |
| **app.virtualnet** ★v10 | com.droidrooter.virtualnet | —（纯包名） | virtualnet | C |
| **app.screenrecorder** ★v8 | AZ/DU/XRecorder 5 变体 | —（纯包名） | screenrecorder | C |
| **app.appium** ★v16 | io.appium.uiautomator2.server(+.test) / io.appium.settings | appium, uiautomator2 | appium | B |
| **app.test_orchestrator** ★v16 | androidx.test.orchestrator | —（纯包名） | androidx_test | C |
| **app.hma** ★v17 | com.tsng.hidemyapplist | hidemyapplist | hma | B（ANTI_DETECT） |
| **app.lsposed_manager** ★v17 | org.lsposed.manager | LSPosed | lsposed | C |

### 匹配逻辑

- 证书钉住优先，签名不匹配排除。证书匹配或任一 DEX 内容命中最高为 B，库中标 C 的条目始终为 C。
- 有 DEX 探针但内容未命中时，精确包名仅给 C。
- 均空 → 纯包名 C 级

---

## 五、内存与注入痕迹（C6）

| 检测项 | 说明 | 置信 |
|---|---|---|
| mem.injected_memfd | memfd 显示名含 zygisk/lsposed/jit-cache | B |
| mem.known_path | maps 含 lspd/riru/XposedBridge.jar/libzygisk/edxp | C |
| mem.libart_cow | libart 可执行段存在 Private_Dirty COW 脏页 | B |
| mem.fd_data_adb | fd readlink 指向 /data/adb | B |
| mem.hidden_mapping | linker 链表存在但 maps 不可见（maps 抹除） | B |
| mem.maps_tampered | 完整非空 maps 未包含自探针映射，读取失败或格式异常不判 | **A** |

> ⚠️ NyaZygisk v2.5-r1 已实现从 maps 和 solist 双隐藏

---

## 六、完整性与自保护（C7 + SelfGuard）

| 检测项 | 说明 | 置信 |
|---|---|---|
| integrity.prologue.* | 自身 JNI 入口 prologue 内存≠磁盘（A 级物理不变量） | **A** |
| integrity.got_hooked.* | 按进程位宽读 4 或 8 字节 GOT 槽，解析地址与磁盘期望不符（排除 IFUNC） | **A** |
| integrity.got_anon.* | GOT 解析到匿名区（蹦床特征） | **A** |
| selfguard.repackaged_signature | 当前 APK 签名摘要与签名构建基准不一致 | **A** |
| selfguard.dex_crc | 全部 DEX 的 CRC32 聚合值与签名构建基准不一致 | B |
| selfguard.tracer_pid | TracerPid > 0（被跟踪） | B |
| selfguard.debugger_attached | 子进程 PTRACE_ATTACH 返回 EPERM（调试器） | B |

---

## 七、内核接口行为（C8）

| 检测项 | 说明 | 置信 | 备注 |
|---|---|---|---|
| behavior.ksu_supercall | reboot(0xDEADBEEF,0xCAFEBABE) → anon_inode:[ksu_driver] | B | fork 隔离 + SIGSYS handler |
| behavior.apatch_supercall | arm64 上 HELLO 返回 0x11581158 | B | 受调用方授权限制。其余返回值不产出发现，生产采集未启用计时判定 |
| behavior.legacy_prctl | prctl(0xDEADBEEF) 原厂返回 -EINVAL 被改 | C | 旧版 KSU 存量 |
| behavior.selinux_label.* | 写探测 label：EPERM=域存在 / EINVAL=不存在 | B | PayPal 向量 |
| behavior.nativebridge_sticky | NativeBridgeError()=true（粘滞标志） | B | ZN/ReZygisk 向量 |
| behavior.ptrace_residue | 父进程 eventmsg == zygote PID | **A** | ⚠️ NeoZygisk ≥10-30 清除 |
| behavior.triple_diff | 同一路径三路调用结果不一致 | **A** | 物理不变量 |

### supercall 特征库（3 族）

APatch 按实际进程架构门控。测试诊断用 MATCH、NO_MATCH、UNSUPPORTED、NOT_RUN 和 UNKNOWN 分别表示匹配、已执行未匹配、架构不支持、明确跳过和无可信结果。只有匹配产生原有 B 级发现。错误号由本轮裸返回值推导，普通错误不能证明授权状态。诊断不单独计分。

| family | magic/superkey | 框架 |
|---|---|---|
| ksu_reboot | deadbeef / cafebabe | ksu |
| apatch_supercall | su / helloCmd=11581000 | apatch |
| ksu_prctl | deadbeef | ksu（≤v1.0.5），仅使用当前快照中唯一有效的高位 32 位魔数 |

---

## 八、硬件证明（C13 Attestation）

仅在 L3 取得受信硬件证明后交叉核验。系统锁声明读取 `ro.boot.flash.locked` 的 0 或 1，补丁声明取 `Build.VERSION.SECURITY_PATCH` 的有效日期并按年月比较。缺失或无效值跳过对应判断。应用当前没有明确否定 StrongBox 支持的机型清单。

| 检测项 | 说明 | 置信 |
|---|---|---|
| attest.keybox_revoked | 证书链序列号命中 CRL | **A** |
| attest.cross.bootloader_lock_mismatch | 系统声称锁定但证明 deviceLocked=false | **A** |
| attest.cross.verified_boot_state | verifiedBootState 非 Verified/SelfSigned | **A** |
| attest.cross.patch_level_future | 证明补丁级别晚于系统声称 | **A** |
| attest.cross.strongbox_capability_mismatch | 声称 StrongBox 且机型库明确标为不支持，未知跳过 | **A** |
| attest.software_backed | 软件 attestation（可伪造） | B |
| attest.degraded.first_api_level | < 26 设备只采集不采信 | C |

### 校验规则

- 双根锚定（RSA 2016 过期信任豁免 + ECDSA P-384 2026 新根）
- **RKP-only**：first_api_level ≥ 36 → RSA 链 = 伪造信号（A1 新增）
- 只信链上第一个 attestation 扩展
- attestationApplicationId 绑定（防中继）
- CRL 影子降级警示（CRL-clean ≠ 可信）

---

## 九、规则层（31 条 · 权重表；2026-11-12 审计补齐 close-detection-gaps 起 11 条）

| 规则 | 框架/类别 | 匹配前缀 | 权重 |
|---|---|---|---|
| rule.magisk | magisk | app.magisk, mount.source_magisk, mount.debug_ramdisk, path.debug_ramdisk, sock.fs.magisk_socket, prop.init_svc_magisk, mount.stdev_deviation, behavior.selinux_label.magisk | 12 |
| rule.ksu | ksu | behavior.ksu_supercall, app.ksu, path.ksu, sock.ksud, behavior.legacy_prctl, behavior.selinux_label.ksu_file | 14 |
| rule.ksunext | ksunext | app.ksunext | 12 |
| rule.sukisu | sukisu | app.sukisu | 12 |
| rule.apatch | apatch | behavior.apatch_supercall, app.apatch, path.apatch | 14 |
| rule.lsposed | lsposed | sock.lsposed, mem.known_path, behavior.selinux_label.lsposed, path.riru, prop.riru_bridge | 12 |
| rule.zygisknext | zygisknext | behavior.nativebridge_sticky, behavior.ptrace_residue, path.zygisk, sock.zygiskd, sock.fs.zygisk, path.rezygisk, mem.injected_memfd | 12 |
| rule.rezygisk | rezygisk | path.rezygisk | 12 |
| rule.vector ★新 | vector | app.vector | 12 |
| rule.neozygisk ★新 | neozygisk | app.neozygisk | 12 |
| rule.nyazygisk ★新 | nyazygisk | app.nyazygisk | 12 |
| rule.hook | HOOK（通用） | triple.svc_libc, triple.java_native, behavior.triple_diff, integrity.prologue, integrity.got_, mem.maps_tampered, mem.hidden_mapping, mem.fd_data_adb | 15 |
| rule.anti_detect | ANTI_DETECT（隐藏栈） | mount.too_clean, prop.area_anomaly, mount.fstype_cross, app.hma, path.hma. | 16 |
| rule.su_binary | ROOT_USERSPACE | path.su. | 8 |
| rule.repackaged | REPACKAGED | selfguard.repackaged_signature, selfguard.dex_crc, mem.known_path, app.lspatch | 18 |
| rule.trickystore | trickystore | attest.keybox_revoked, attest.cross., attest.software_backed, path.trickystore | 18 |
| rule.susfs | susfs | mount.fstype_cross, fs.susfs | 16 |
| rule.pif | pif | prop.build_pair., path.pif | 12 |
| rule.trustmealready ★新 | trustmealready | app.trustmealready | 12 |
| rule.zygiskdetect ★新 | zygiskdetect | app.zygiskdetect | 10 |
| rule.attestation_info | ATTESTATION_SPOOF（降级标注） | attest.degraded, attest.rejected | 6 |
| rule.frida | INSTRUMENTATION | frida., path.frida. | 16 |
| rule.emulator | EMULATOR | emulator., battery. | 14 |
| rule.virtual_env | VIRTUAL_ENV | virtual. | 14 |
| rule.network_mitm | NETWORK_MITM | network.vpn, network.proxy, network.global_proxy | 8 |
| rule.sim_anomaly | SIM_ANOMALY | sim., geo. | 8 |
| rule.automation | AUTOMATION | automation., input., app.appium, app.test_orchestrator | 12 |
| rule.screenshare | SCREEN_SHARE | screenshare., app.screenrecorder | 14 |
| rule.fakegps | GPS_SPOOF | app.fakegps | 10 |
| rule.fakecamera | CAMERA_SPOOF | app.fakecamera | 12 |
| rule.deviceidchanger | DEVICE_SPOOF | app.deviceidchanger, app.virtualnet | 10 |

---

## 十、评分模型（2026-12-18 主机回放）

### 当前产品行为

`ScoreModel.score` 把每条发现的权重累加到框架域，缺少框架时用分类名。反检测类先将单条权重乘 1.5 并向零取整。每条规则只加分一次，加到规则自身的框架、分类或 generic 域。前缀越长越优先，同长时先选框架规则，再按声明顺序选择。

| 内置规则样例 | 发现基础分 | 命中规则和加分 | 最终域权重 | 总分 |
|---|---|---|---|---:|
| app.ksunext(B) | ksunext 15 | rule.ksunext +12 | ksunext 27 | 10 |
| 两条不同的 path.ksu.*(C) | ksu 10 | rule.ksu +14 | ksu 24 | 8 |
| mount.fstype_cross.fixture(B) | ROOT_KERNEL 15 | rule.susfs +16 | ROOT_KERNEL 15、susfs 16 | 14 |
| mount.too_clean(B) | ANTI_DETECT_PRESENT 22 | rule.anti_detect +16 | ANTI_DETECT_PRESENT 38 | 12 |

A/B/C 基础权重为 40/15/5。各域权重分别开方再求和，截去小数后乘 2。默认已定性限制在 50–100 分，未定性限制在 0–49 分。当前生产评分先按同轮五元组去重，定性由以下任一条件触发；规则加分本身不触发定性。

- 至少一个 A，或两个不同 rule ID 且证据域不同的 B。证据域是非空白 framework；缺失或空白时使用 category。framework 域和 category 域分开比较。
- SIM 组 `sim.all_absent`、电池组 `battery.framework_only` / `battery.zero_temperature` / `battery.level_without_voltage`、传感器组 `emulator.sensors_absent` 必须各有至少一条 C。节律 B（`emulator.sensor_constant`）不在清单内。

证据向量按 ID 去重。原始报告仍保留每条观测；评分视图按 collector、ruleId、confidence、category、framework 五元组去重，空白 framework 等同缺失。不同键即使共用 ID 仍分别计基础权重，但一个 ID 不能构成独立双 B。

### 固定样本对照

下表用固定 L2 输入，关闭规则加分。当前生产评分与对照均按采集器、规则 ID、等级、分类、框架五元组保留第一条。生产只接受单 A、不同 ID 且不同类型证据域的双 B，或 SIM、电池、传感器三个指定子系统各至少一条清单内 C。相同 ID 的来源或等级冲突单独标出。**粗体**表示已定性。

| 输入 | 2026-12-18 旧版 | 仅去重 | 当前生产 |
|---|---:|---:|---:|
| 同一 app.magisk(B) 两次 | **50** | 6 | 6 |
| 同一 sim.all_absent(C) 三次 | **50** | 4 | 4 |
| KSU 行为与管理器，同域双 B | **50** | **50** | 10 |
| Magisk 管理器 B 和同域路径 C | **50** | **50** | 8 |
| C5 同时发现 KSU 和 Magisk，跨域双 B | **50** | **50** | **50** |
| 跨域 B+C，含 C12 复合 B 与 ADB C 的两条输入 | 12 | 12 | 12 |
| 三项电池 C | **50** | **50** | 6 |
| 无 SIM 加两项电池 C | **50** | **50** | 10 |
| 无 SIM、电池异常、传感器缺失各一项 C | **50** | **50** | **50** |
| 无 SIM、电池异常和传感器节律 B | 16 | 16 | 16 |
| 无电话硬件、传感器缺失、电压缺失 | 10 | 10 | 10 |

在仓库根目录运行 `./gradlew --offline :core:rules:test :core:engine:test :feature:report:test`。逐例输入、域权重和三列结果可在 `core/engine/build/test-results/test/TEST-*.xml` 的 `ScorePolicyReplayTest` 标准输出中复核。第三列调用生产 `ScoreModel`；中间列为冻结的仅去重对照。旧版报告保留其历史结论，不按当前口径重写。


## C9 动态插桩检测（Frida 四防线，2026-11-10 补录——此前目录缺失该域）

| 检测项 | 说明 | 置信 |
|---|---|---|
| frida.maps_strings | /proc/self/maps 扫 frida-agent/linjector/gadget 模式 | B |
| frida.thread_names | /proc/self/task/*/comm 扫 gum-js-loop/gmain/pool-frida | B |
| frida.rwx_pages | 连续 RWX 匿名页 + Frida 典型布局 | B |
| frida.dbus_port* | frida 控制端点探测，两段判据（2026-12-16 按真实 frida-server 重定）。发 D-Bus 握手起步行（NUL + 不带机制的 AUTH）后：① 回整行 `REJECTED <机制列表>`（GDBus 认证状态机对裸 AUTH 的固定应答）→ 旧式裸 D-Bus 传输，留给更早的 frida（无样本，未验证）；② 等不到应答则补发一个空行——真实端点对裸握手不应答，控制端点的 libsoup 要读到请求头结束才判定无效并回 HTTP 400（半关闭不行，它只断开连接不回 400）；拿到 400 后另起连接发 `GET /ws` 升级请求，`101` 且 `Sec-WebSocket-Accept` 等于对固定 Key 的规定值才命中。frida-server 16.5.7–17.26.2 都是这个形态（HTTP 服务，D-Bus 走 `/ws` WebSocket）；只回 400 的普通 HTTP 服务不产出。含 EXTERNAL / ANONYMOUS 字样的其它文本不算。⚠️ 端口枚举 API28+ 受 EACCES 门控（默认 27042 恒探测且恒排候选首位；多端口仅 root/旧版可达，改端口兜底=其余三防线）。2026-12-14 起才在设备上真正生效（此前无 INTERNET）；设备实证见 DETECTION_ACCURACY。等待预算 = 总量 300ms ÷ 候选数（下限 5ms；2026-12-17 由 100ms 提高以留余量——两段式要两步都等到，设备忙时应答有长尾），握手读、补空行后的读、确认步骤的连接与读各用一份——等待只发生在端口开着时（真实端点在场时握手后的第一步恒等满，静默监听至多耗两份），干净设备零成本 | B |

---

## C10 虚拟环境/模拟器检测（四维交叉，2026-11-12 补录 + Google 测试栈扩展）

| 检测项 | 说明 | 置信 |
|---|---|---|
| emulator.qemu | ro.kernel.qemu=1（host 注入，不可伪装） | **A** |
| emulator.hw.qemu | /dev/qemu_pipe、/dev/goldfish_pipe（★v16 新内核 ranchu）、/dev/socket/qemud 设备节点 | **A** |
| emulator.cpu_mismatch | Build ABI=arm 但 /proc/cpuinfo=x86（架构声明不一致） | **A** |
| emulator.build.* | FINGERPRINT/MODEL/PRODUCT/HARDWARE 含 generic/sdk_gphone/ranchu/goldfish/vbox 等 9 模式 | B |
| emulator.avd_name ★v16 | ro.boot.qemu.avd_name / ro.kernel.qemu.avd_name 存在（host 注入键，真机无此属性；cuttlefish 同样设置） | B |
| emulator.sensor_goldfish ★v16 | 传感器 name/vendor 含 goldfish（模拟器虚拟 sensor HAL；真实 MEMS 无此命名） | B |
| emulator.sensor_constant | 加速度计 ≥16 样本/≥100ms 逐字节恒定（虚拟传感器物理特征） | B |
| emulator.sensors_absent | 加速度计+陀螺仪全缺失（低端设备合法缺失） | C |
| emulator.no_telephony | 无基带（WiFi-only 平板合法） | C |
| emulator.gl.swiftshader | SwiftShader 软渲染（Android Go 低端合法） | C |

> 无头模拟器（AS `-no-window` / Gradle Managed Devices）guest 内不可区分：GMD 即标准 google_apis AVD 镜像，上述 qemu/ranchu/sdk_gphone 照常命中。已知边界：Cuttlefish（crosvm 架构）qemu 系向量全不命中（avd_name 可命中），待补 C 级模式。

## C11 行为异常（自动化扩展，2026-11-12）

| 检测项 | 说明 | 置信 |
|---|---|---|
| automation.instrumented ★v16 | 进程被 am instrument 驱动：线程 comm=`Instrumentation`（androidx.test 1.5+ "InstrumentationThread" 截断，2026-11-12 Pixel 4/API 33 实证）或 `Instr:` 前缀（AOSP 老路径）或 mInstrumentation 实例非基类（反射；实证 Android 13 下可用）。★v16.1 读取下沉 native（ProcSelfReads：JVM 层 File hook 失效，libc 路径由 C7 GOT 完整性兜底） | B |
| automation.known.* | 已知自动化工具无障碍服务（AutoJS/Tasker/按键精灵等包名，或组件字符串含 uiautomator/appium——★v16 组件级匹配，任意测试包名下的 uiautomator2 服务可命中） | B |
| automation.unknown.* | 非白名单无障碍服务（不参与定性） | C |

### C9 加固（2026-11-16，frida 变异链对抗，P8 受控改名实验实证）

| 检测项 | 说明 | 置信 |
|---|---|---|
| frida.external_mapping ★ | /data/local、/sdcard、/storage 路径可执行映射（SELinux 物理禁止 untrusted_app 加载——达成必经 root 改标签） | B |
| frida.rwx.anon_clusters ★ | 无名匿名 RWX 簇 ≥2 处或 ≥16KB（gum 运行时代码生成足迹；改名免疫。替代旧 frida.rwx.pages——其连续段判据有 trailing bug 且对离散簇盲） | B |
| frida.glib_threads ★ | gmain+gdbus 线程共存（GLib 栈指纹；2026-11-16 升 B——自进程范围+依赖审计+三厂商零证据） | B |

### 2026-11-16 B 类推进：glib_threads 升 B + Cuttlefish C 面

| 检测项 | 说明 | 置信 |
|---|---|---|
| frida.glib_threads（C→**B** 升级） | gmain+gdbus 共存。升 B 论证：① 探针只扫**自身进程**——FP 面是自家依赖是否引入 GLib（非 OEM 系统形态）；② 依赖审计零 GLib 系（compose/bouncycastle/kotlinx/自有 native）；③ 三厂商干净实证零命中（Pixel4/小米A16/RedmiA15） | B |
| emulator.cuttlefish ★ | crosvm 官方无头虚拟设备形态（cutf contains / cvd product-device 全等双判据）。qemu 系向量对 cuttlefish 全盲；无实机矩阵证据按原则 C 起步；avd_name B 面另覆盖 | C |

### 2026-11-17 多开识别三防线（C10 + DB v18）

| 检测项 | 说明 | 置信 |
|---|---|---|
| virtual.clone_user ★ | clone 类 profile 环境（OEM 双开/分身）。主判据 API30+ user-type 语义（isProfile && !isManagedProfile——P8 实证原生 CLONE 分到 userId=10，**999 非原生标准**仅 MIUI 老形态兜底）；work profile 保持合法豁免 | C |
| virtual.uid_mismatch ★ | 容器内 uid↔包名物理错位（getPackagesForUid 不含自身 / cgroup uid_ 段不一致）——现代容器 hook getFilesDir 令路径判据失效后的补强 | C（矩阵+容器实测后议 B） |
| app.dual_space / app.parallel_space / app.vmos ★v18 | 三族多开/虚拟化工具装机（包名均经 Play/官网实证） | C |

## C12 屏幕共享（虚拟显示器扩展，2026-11-19 补录——virtual-display-detect）

> Ground truth：docs/calibration/virtual-displays.md（API35 实验室，scrcpy 5.0.1）。
> 分类器：`VirtualDisplayClassifier`（五类，特征表 CALIBRATION_VERSION 数据化维护）。

| 检测项 | 说明 | 置信 |
|---|---|---|
| screenshare.virtual_display_shell_control ★ | 自身位于 **shell 建屏**（name="scrcpy"，owner uid 2000）且 ADB 姿态共现——复合信号（两族独立信号，非单信号定级）；该 B 归入 scrcpy，ADB 姿态 C 归入 REMOTE_CONTROL，仅这两条不能定性 | **B** |
| screenshare.virtual_display_posture ★ | 自身位于非默认显示器（非 legit-cast-oem 类）——weight-only；矩阵核验前不升 | C |
| screenshare.virtual_display_observed ★ | 存在非默认显示器（本 app 不在其上）；shell-owned 类同样适用（rename 免疫面：socket A 级在 Enforcing API35 门控不可达时的兜底向量） | C |

分级纪律：`legit-cast-oem` 白名单（DeX/投屏/副屏）矩阵核验前为空，未匹配一律 `unknown` C 级；`shell-owned × ADB` 是唯一 B 路径。
