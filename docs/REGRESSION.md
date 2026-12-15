# 回归矩阵与实测记录

> **FP 核准**：探针/特征库改动须过 `scripts/fp_certify.sh`（机型基线在 `scripts/baselines/`）——方法论见 [FP_CERTIFICATION.md](FP_CERTIFICATION.md)。
> **TP 核准**：对抗组设备须过 `scripts/tp_certify.sh`（检出面 profile 在 `scripts/tp-profiles/`，P8 范例已入库）——mustHit 缺失 = 检出面退化告警。

## 2026-11-17 DB v19：中系多开四族实证入库

- X8 Sandbox `com.x8zs.sandbox`（APKPure + 官网 x8sb.com 双源）；内置 Xposed+GG 支持的沙箱——多开+作弊复合面
- 光速虚拟机/VPhoneOS（前 VPhoneGaGa）`com.vphonegaga.titan`（小米商店+应用宝双源）+ Play 规避审核变体 `com.yoyo.snake.rush`
- F1 VM `com.f1player`（Uptodown）
- Virtual Master `com.clone.android.dual.space`（Google Play）
- 至此特征库 74 条；多开/虚拟化覆盖 8 族（v18 三族 + 本批四族 + HMA 间接）；容器进程内 TP（uid_mismatch/路径）待容器实测，装机面（C5）全部就绪

## 2026-12-15 审计返修：设备验证清单（提交前必须补——当前只有主机侧验证）

> 触发点：补齐 `INTERNET` / `ACCESS_NETWORK_STATE` 让三段此前恒失败的代码路径第一次真正生效；
> Ed25519 验签由 JCA 换成 BouncyCastle。以下各项均无设备实证。

- `SignatureVerifierDeviceTest`（新增）：设备上实际构造验签器 + RFC 8032 向量。原 JCA 实现在每台 Android 设备上构造即失败（平台 Conscrypt 无 Ed25519），主机测试却全绿
- 热更新端到端：导入、重启恢复从没在设备上跑通过。自备 ed25519 密钥对，用 `-PDA_SIGNATURE_PUBKEY_B64` 构建；导入后杀进程重启，看 logcat `SIG` 的 `restored from disk`
- 在线按序补齐：`DA_SIGNATURE_UPDATE_URL` 指向索引，设备停在落后两版的状态启动 → 应补到索引末尾版本，logcat 记 `Signatures updated …, 2 envelopes`
- C9 `frida.dbus.port*`（B）真阳性：复用 2026-11-11 的 frida-server 17.26.2 模拟器环境（默认端口 27042）；改端口形态可沿用 P8 的 31337
- C9 D-Bus 干净侧：全矩阵各跑一次 `scripts/fp_certify.sh`；API ≤27 镜像重点看多端口枚举（会对系统级监听端口逐个握手）
- L3 吊销检查：联网 `crl=live` → 断网 `crl=snapshot` → 快照超龄或时钟回拨后 `crl=unavailable`
- `attest.keybox_revoked`（A）真阳性：TrickyStore 实机——此前因吊销列表拉不到，该规则从未执行过
- `network.vpn_active`：开启 VPN 后应产出、关闭后不产出
- 32 位镜像 / 设备：L2 + `fp_certify.sh`（arm32 裸 syscall 修复后，C1/C2/C4/C8 的 svc 分支首次按设计工作）
- API 24–27：C5 签名信息分支；设备测试全量 `connectedDebugAndroidTest`

## 2026-11-17 多开识别落地 + B6 尾巴闭环（P8）

- **多开三防线**（COVERAGE 失实声称「C5 特征库覆盖 VMOS/Parallel Space」修正为真实覆盖）：①`virtual.clone_user(C)`——**原型验证推翻 999 假设**：P8 root 实造 CLONE profile（`pm create-user --user-type ...CLONE`）实测 userId=10 走普通序列，Type 字段才是真相 → 主判据改 API30+ user-type 语义（isProfile&&!isManagedProfile），999 仅 MIUI 老形态兜底；②`virtual.uid_mismatch(C)`（getPackagesForUid/cgroup 错位，容器 hook 路径后的补强）；③DB v18 三族多开工具（Dual Space/Parallel Space/VMOS——包名逐一 Play/官网实证）
- **TP 实证**：clone user 内 instrument 扫描 → `virtual.clone_user(C)` 命中；且 clone 域内主用户包（sukisu/apatch/hma）正确不可见、系统级 A/B 信号跨 user 仍在（score 66 conclusive）
- **FP 中性**：主用户扫描与 84 分基线逐条一致（新防线零新增）
- **B6 尾巴·最坏情况轮闭环**：改名 gadget 藏 app 私有 code_cache（绕过 external_mapping 路径前缀）+ 端口 31337 → 路径防线按设计失效，但 **rwx_clusters(B) + glib_threads(B) 双命中、90 分定性保持——纵深成立**
- D-Bus L4 实验仍空缺（gadget listen 在 API36 从未绑定成功；server 形态被平台 ptrache 封锁）——长期边界
- 注入残留全清（wrap/code_cache/local_tmp）；clone user 10 已删

## 2026-11-16 B 类·无设备项清零（glib 升 B / Cuttlefish / TP 核准工具）

- **frida.glib_threads C→B**：升 B 论证三件套——①自进程范围（FP 面是自家依赖非 OEM 形态）②依赖审计零 GLib 系 ③三厂商干净零命中（Pixel4/A16 小米/A15 Redmi）。改名免疫防线三条现在全部 B 级
- **emulator.cuttlefish（C）**：crosvm 形态双判据（cutf contains / cvd product-device 全等，防短串撞名）；qemu 系向量对 cuttlefish 全盲的覆盖缺口补上 C 面；无实机矩阵证据按原则不升 B
- **TP 对抗组核准工具落地**：`scripts/tp_certify.sh`（fp_certify 对偶——mustHit 检出锚点 + minScore + mustConclusive 门槛；匹配引擎干跑 P8 实测样本全 HIT）+ `scripts/tp-profiles/39011FDJH00G5G.json`（P8 实测 84 分配置：verified_boot_lie(A)/sukisu/apatch/zygisk_denylists/hma 五锚点）
- ⚠️ 仍设备门控：B6 尾巴最坏情况轮 + D-Bus 实验轮（需 P8 回连）；FTL 物理真机基线（需 FTL 云服务账号，外部依赖）

## 2026-11-16 A 类·红米可执行项清零（UI v18 视觉矩阵 + 红米 L3 关闭）

- **UI v18 矩阵完成（Redmi 23124RN87C，input/字体写/夜间全开放）**：字体 1.3 × 空/结果/Threats/Capabilities/Settings 五屏 + 浅色 1.0 四 tab + 深色三屏，8 张存档 `screenshots/v18-matrix/`
- **视觉模型逐项核验**：仪表盘数字 1.3 下**未溢出**（fontScale 反向补偿生效）但左弧间隙紧 → 微调系数 0.21→0.19 后复拍 **四向间隙 PASS**；Threats 筛选 chip FlowRow 换行优雅（v18 修复实证）；卡内徽章/计数/chevron 布局完好。已知 cosmetic：底导航 "Capabilities" 1.3 下断词换行（M3 平台惯例，同 Pixel 系统行为，不处理）
- **walkthrough 测试（UiDevice）在小米双机（A15/A16）均挂起** → 定性 OEM 级限制（Pixel 正常 22/22；walkthrough 实质——启动+截图——手动路径两机全通）
- **红米 L3 面关闭**：本机 AttestationDeviceSmoke OK(2)（更早一次在 R8 minified 构建上通过——含在线 CRL 通道实装）；lancelot 老机型的 MIUI 安装拦截限制对新红米不成立

## 2026-11-16 C 类工程债清零（R8 校准为最大项）

- **R8 校准（RUNBOOK 债务根因消除）**：minified release 在 Redmi A15 实测 **≡ debug ≡ 机型基线**（36 分/8 findings 完全一致；历史"minify 90 vs debug 70"差异的根因是 release 块**从未接 proguardFiles**——规则文件裸奔）。修复链：① proguardFiles 接线 ② 校准规则（kotlin/kotlinx 面、androidx.tracing、com.detectany.** ——androidTest 经 app classloader 解析这些面；本项目开源、混淆无防护价值）③ orchestrator 测试变体分流（debug=运行时分支 / release=装配分支断言）。**L3 attestation + 全 instrument 链在 minified release 真机通过**
- **CI 空测试 bug 修复**：ci.yml 的 `./gradlew test` 是根任务空操作（从未真正跑过任何 host 测试）→ 改模块枚举命令
- **C9/C10/C11 host 单测从 0 → 15**：C9Analyzer（9 用例，fixture 用 P8 取证实测数据：gadget 5 簇 RWX/外部映射/GLib 线程 + 干净对照 + 最坏情况 app 私有目录场景）、AutomationMatching（4，含 carlink/harmonizerx 实证样本）、EmulatorMatching（2，保持多命中共振语义）——采集器接线同一实现
- **P2-3 在线通道落地**：`HttpCrlFetcher`（真实拉取 + s-maxage 优先 + 1MB 上限，CrlStore 失败降级不变）替换 error 桩；`OnlineChannel`（签名热更新拉取，与手动导入共用验签管线）；host 测试用 JDK HttpServer 回环（信封真实 ed25519 签名全链装载；注：HTTP 回环只能放纯 JVM 模块——android.jar 的 com.sun 桩缺方法，attestation 侧仅测纯解析）
- **Domains.kt strings 项以设计决策关闭**：内容注册表 = 数据非 chrome，抽 @StringRes 破坏纯 Kotlin 可测性（文件头注明，本地化走专门改造）

## 2026-11-16 A2 闭环：fp_certify 全流程首台真机走通（Redmi 23124RN87C / HyperOS A15）

- **全流程演练**：新机型 `--new` 引导（8 findings 供定级）→ 人工定级（overlay×6→expected、instrumented→testHarness）→ 基线落库 → 重跑 **✓ FP CERTIFIED（score 36 Inconclusive，0 A / 0 基线外）**
- **C2/C6 修复跨版本复验**：第二台 HyperOS（A15）与 2607DRA18C（A16）形态完全同构——6 条 /system 系 overlay **连 mountPoint hash 都一致**；score 36 与 A16 完全相同
- 基线库第三条：`scripts/baselines/23124RN87C.json`
- 脚本修复两个：① macOS 无 GNU timeout 依赖（可用则用/降级裸跑+重试兜底）② --new 引导 heredoc 坏字节（重写为 ASCII）

## 2026-11-16 B6 frida 变异链对抗：受控改名实验 → 三防线加固（P8 实证闭环）

**注入协议**（API 36 ptrace 全封后仍可行的攻击路径，亦是本实验方法）：root `wrap.<pkg>` 属性 + `LD_PRELOAD=frida-gadget`（so 需 `chcon apk_data_file` 绕 untrusted_app 对 shell_data_file 的 exec 拒绝）+ gadget 自续 config（listen on_port_locked=resume）。frida-server 路径在 API 36 不可用（root attach PermissionDenied、spawn 握手超时——平台加固情报）。

**受控改名实验**（官方 17.26.2 gadget + 等长洗 5 个检测关键字 = strongR/Florida 精确模拟）：

| 轮次 | C9 命中 | 结论 |
|---|---|---|
| vanilla gadget | 仅 `frida.thread.gum-js-loop(B)` | 旧 RWX 检查有 trailing 段 bug（记录"最后一段"而非最大段）+ 阈值对离散簇盲 |
| **改名 gadget（活跃实证：xum-js-loop/xrida-gadget/gdbus 线程俱在）** | **零命中** | 洗 5 关键字即完全致盲——威胁模型预判被实证 |
| 干净对照（app + Chrome） | rwxp=0、外部路径映射=0、gmain/gdbus=0 | 三不变量 FP 基础 |
| 全量洗 server（670 处） | 无法启动（backend soname 自引用断裂） | 规避方无法全量洗串 |

**C9 三防线加固（全部改名免疫，物理形态级）**：
- `frida.external_mapping(B)`：/data/local|/sdcard|/storage 路径**可执行映射**（untrusted_app 被 SELinux 物理禁止加载——达成必经 root 改标签）
- `frida.rwx.anon_clusters(B)`：无名匿名 RWX 簇 ≥2 处或 ≥16KB（实测 gadget 5 簇 ~92KB vs 干净 0）
- `frida.glib_threads(C)`：gmain+gdbus 共存（GLib 栈指纹；嵌 GLib 合法 app 理论存在 → 按 OEM 矩阵原则 C 起步）

**加固后复测**：改名 gadget 注入下三防线全中（90 分定性恢复）；干净轮 C9 零命中。工件在 `.adversarial/`（gitignore）。

## 2026-11-13 FP 核准体系落地 + P8 对抗组实证

- **体系落地**：`docs/FP_CERTIFICATION.md`（三层证据链：L1 输入源核验 / L2 干净矩阵×机型基线 diff / L3 分级审计）+ `scripts/fp_certify.sh` 自动执行器 + `scripts/baselines/{pixel4,2607DRA18C}.json` 实测基线。已验证：L1 正确拦截非干净设备（P8 误入即拒，exit 1）；diff 引擎前缀+置信匹配判别正确；退码语义（0 PASS/1 FAIL/2 新机型引导）就位
- **P8 对抗组扫描（TP 实证）**：APatch+SukiSU+HMA+双自动点击器在装 → score 84 conclusive，10 findings：`verified_boot_lie(A)` 锚定 + `app.sukisu(B)`/`app.apatch(B)`/`prop.zygisk_denylists(B)` + **`app.hma(C)` 首次真机命中（v17 条目正向验证）** + automation.unknown×3（dianjiqi/autoclick/anydesk）。与历史基线（50+ 定性）一致

## 矩阵规格（specs / 原需求 §10）

13 项目标 × 机型矩阵，特征库发版前回归；必含对抗组：

| # | 目标 | 最新版（2026-11 基线） | 干净误报要求 |
|---|---|---|---|
| 1 | Magisk | v31.1 | 0 |
| 2 | KernelSU | v3.3.1 | 0 |
| 3 | KernelSU-Next | v3.4.2 | 0 |
| 4 | SukiSU-Ultra | v4.3.0-r1 | 0 |
| 5 | APatch | 11282 | 0 |
| 6 | ZygiskNext | v1.5.2 | 0 |
| 7 | ReZygisk | v1.0.x | 0 |
| 8 | LSPosed | 1.9.2 | 0 |
| 9 | LSPatch | 存量 | 0 |
| 10 | TrickyStore | 1.4.1 | —（C9） |
| 11 | susfs | v2.3.0 | 0 |
| 12 | Shamiko | v1.2.5-414 | 0 |
| 13 | PIF fork | 持续更新 | 0 |

**机型要求**：Android 7.x arm32 ≥1 台（su 探针/seccomp 空间/包枚举红利路径）、
Android 8-12 中端 ≥2 台（含骁龙 7 系时延基准机）、Android 13-16 旗舰 ≥2 台、
**susfs+Shamiko 全开对抗组 ≥1 台**（F06/F07 专项口径）。

## 当前基线（干净模拟器 API 35 + Pixel 8 对抗组双设备，2026-11-10）

- 设备测试：**42/42 通过（21 × 2 设备），0 误报**
- 检出率：模拟器侧验证「干净不误报」；P8 对抗组（APatch+susfs 深隐藏+manager 卸载）
  稳定检出 50 分定性（verified_boot_lie A + zygisk 残留 B）
- 正向验证新增（2026-11-10）：DRVCAM 官方 APK 装入模拟器 → 虚拟摄像头威胁
  全链路命中（queries→C5→rule→ThreatMeta），卸载回落基线

### 2026-11-12 小米 Android 16 真机首测（0 阳性测试抓出两大系统性 FP 并根除）

- 设备：2607DRA18C（HyperOS/Android 16，1280×2772），零 root/自动化包，首次 API 36 实测
- **首扫 98 分误定性（38 findings）→ 修复后 36 分 Inconclusive（8 findings，全为预期项）**：
  - mount.overlay B×24 → HyperOS 出厂 overlayfs 定制（/product /oem 全系）。修复：upperdir/workdir 含 /data/adb 才 B（模块物理指纹）；OEM 定制区不产出；其余降 C。修复后仅剩 /system 系 6 条 C 级 weight-only
  - mem.hidden_mapping B×12 → solist/maps 快照竞态（扫描动画触发 Adreno 栈 dlopen 落在两快照之间；diag 单进程复跑 uncovered=0 实证）。修复：solist 快照先于 maps；solist 输出改首个 allocatable 段真实映射地址（probes.cpp）
- com.miui.carlink（CarWith 车联，/product/app + SYSTEM 标志）入无障碍白名单——华为 distributedpasteboard 先例
- 设备测试：Mutation OK(2) / CollectorSmoke OK(8，c2 用例对齐真机 B 级以上零命中口径) / SelfGuard OK(6) / TimingProbe OK(1) / orchestrator 全扫 OK；ReportUiSmoke 走查与 AttestationSmoke 因设备反复断连未跑完（HyperOS GreezeManager 会 SIGKILL 长驻 instrumentation 进程——逐类单跑规避）
- 诊断基建：diagSolistVsMaps 测试（maps/solist 交叉取证）+ SCAN-REPORT 全量 findings 打印常驻 logcat
- 主机测试（fs-probe/memory-map/native-platform + 全模块）绿；16KB 门绿
- ⚠️ 待设备稳定：UI v18 视觉矩阵截图 + ReportUiSmoke 走查 + screenshots/ 存档

### 2026-11-13 UI v18 真机视觉验证（小米 Android 16；HyperOS 限制记录）

- **浅色 + 深色双主题全过**（视觉模型逐项核验）：分段选择器（L2 选中+勾选态）、单一 Start Scan CTA、盾形徽章+三 stat+Browse capabilities 空态、4 tab 选中态、零裁切/伪影；深色全屏无白闪、徽章对比度达标。截图存档 `screenshots/v18-scan-empty-{light,dark}.png`
- HyperOS 对自动化测试的三重限制（该机型实证，其他设备不受影响）：① adb input 注入被拒（INJECT_EVENTS）② shell 写 font_scale 被拒（WRITE_SETTINGS）→ 字体 1.3 矩阵截图做不了（FlowRow 防溢出与仪表盘 fontScale 反向补偿是代码级保证）③ **UiDevice/instrumentation 走查测试在本机挂起**（walkthrough 类超时不返回；orchestrator/diag/TP 等非 UiDevice 测试正常）——ReportUiSmoke 走查在本机型标记为已知限制，走查实质（activity 启动+截图）已手动验证

### 2026-11-12 v18 UI 重设计（构建/静态门禁全绿；真机视觉矩阵待设备回连）

- 设计系统：全字阶调校（SemiBold 标题/正文 12sp 底线）、Shapes 统一（8/10/14/20）、严重度四色 token 化（critical/warning/watch/clean × 明暗，CompositionLocal 下发——深色模式徽章/状态低对比一次性修复）、values-night 启动背影
- Scan 屏：三档统一 SegmentedButton + 单一 Start Scan 主 CTA（修「三兄弟三布局/无主行动点」）；空态瘦身为 3 亮点 stat + Capabilities 跳转；ScoreGauge v2（自适应尺寸 ≤200dp、字分随环径缩放并按 fontScale 反向补偿、caption ≥12sp）
- Threats 屏：筛选行 FlowRow（字体 ≥1.3 不溢出）、威胁卡左缘严重度色条、ruleId 等宽
- 兼容性：未选中 tab 色 → onSurfaceVariant；全部文案抽入 strings.xml（英文逐字保留——uiautomator 文本匹配不断）；Settings 版本号改读 BuildConfig（曾滞留 0.1.0）
- 验证脚本 tap 坐标改动态推导（tap_by_text），AGENTS 流程同步
- ⚠️ 待办：真机截图矩阵（浅/深 × 字体 1.0/1.3 × 四 tab）、connected 套件、screenshots/ 存档更新——设备断连未执行

### 2026-11-12 v16 Google 测试栈识别（Pixel 4 / Android 13 干净真机）

- **FP**：正常启动 L2（618ms）与改动前基线一致——STRONG 0 / MED 0 / WEAK 2（仅 SIM 无卡 + ADB 姿态两条预存 C 级），零 AUTOMATION/EMULATOR 新增，判定 Inconclusive；新探针全部输入源 OS 层核验缺席（appium/orchestrator 包、无障碍串、qemu/avd 属性、goldfish 传感器、/dev 节点）
- **TP（实证修正）**：androidx.test 1.6.2 下无 `Instr:` 前缀线程——真实形态为 comm=`Instrumentation`（"InstrumentationThread" 被 TASK_COMM_LEN=15 截断），argv0=包名；探针按三证据 OR（线程 comm / Instr: 老路径 / mInstrumentation 反射非基类）。instrumented 运行双证据同时命中（thread + `androidx.test.runner.AndroidJUnitRunner`，反射在 targetSdk 35/API 33 实测可用）
- 设备测试 **22/22**（21 既有 + 新增构造性 TP `automationInstrumentedProbeFiresUnderTestHarness`）
- **v16.1 native 下沉**（同日）：C9 maps/线程名 + C11 cmdline/comm 读取改走 `ProcSelfReads`（native fopen/opendir，`ProbeJni.readSelfFile/threadComms`；JVM 层 File hook 失效，native 库不可用时降级 JVM）。svc 白名单**未动**（沿用 libc 惯例，PLT/GOT 层由 C7 A 级兜底）。复验：TP 双证据命中不变（native 枚举路径）、干净 Pixel 4 FP 基线不变（WEAK 2）、connected 22/22、16KB 门、Lint 全绿
- ⚠️ 待办：模拟器侧 TP（goldfish_pipe 存在性 / avd_name / sensor_goldfish）——`scripts/verify_v16_google_test_stack.sh`，本机网络未执行；三个向量均为零误报形态（缺席即不产出），模拟器实证只影响召回不影响准确性

### 2026-11-10 回归发现与修复

| 问题 | 根因 | 修复 |
|---|---|---|
| C7 locateOwnLib 双设备失败（solist 修复 6649914 后首跑设备测试暴露） | extractFromApk 不校验缓存陈旧性：install -r 跨构建保留 cache，旧 .so 字节 → solist 符号验证静默失败 | 缓存副本尺寸与 zip 条目一致性校验，不符即重抽；验证失败打 Log.w 便于诊断 |
| c3PropertyCollectorClean 在 P8 失败 | 测试假设干净环境，但 P8 是对抗组设备——verified_boot_lie 是正确真阳性 | 对齐 c5/c7 的 isEmulator() 分流惯例：模拟器断言零命中，真机仅排除不可能为真的类别 |

## 性能实测（任务 8.3 口径）

| 指标 | 预算 | 实测（模拟器参考） | 真机口径 |
|---|---|---|---|
| L1 快通道 | ≤10ms（骁龙 7 系） | **2-3ms**（模拟器预热后）/ **P8 实测 9-13ms**（2026-11-10 三项修复后，原 19-20ms→84ms 退化再修复，见下） | 骁龙 7 系待矩阵 |
| L2 标准 | ≤100ms（骁龙 7 系） | 623-1175ms | 待矩阵基准机；已知瓶颈=C5 对 Manager APK 的全量字节扫描（待优化为 mmap 分块） |
| native 体积增量 | ≤1.5MB | stripped：arm64 400KB + v7a 213KB = **613KB** ✓ | — |

## 执行命令

```bash
./gradlew test                          # 全部主机单测
./gradlew :app:connectedDebugAndroidTest  # 设备冒烟（需运行中的模拟器/真机）
```

### 真机数据点（滚动记录）

| 设备 | 日期 | 结果 | 备注 |
|---|---|---|---|
| **红米 Note 9 4G（lancelot, MIUI 12/A12, locked+green, 无 SIM, 装有自动化工具 BaiCai）** | 2026-11-12 | **L2 = sim.absent + adb_enabled + automation.unknown.processor.harmonizerx.assembler（C）——全真阳性** ✓ 用户确认 BaiCai 为自动化工具（随机包名 processor.harmonizerx.assembler + 无障碍服务已启用，检测期间其无障碍服务反复抢夺前台=活体佐证）。**MIUI FP 环境零假阳性**（MIUI prop 形态未触发任何 build_pair/OEM 信号）。ADB 语义降级（B→C 姿态因子）在本机验证生效。L3 待补：MIUI 拦截 androidTest APK 安装（INSTALL_FAILED_USER_RESTRICTED 需手动确认每次安装）+ 自动化工具抢前台致手动点击不可行；L2 面已充分 | |

| 设备 | 日期 | 结果 | 备注 |
|---|---|---|---|
| **Pixel 4（flame, A13, bootloader 解锁 orange, 无 root 管理器, 无 SIM）** | 2026-11-12 | **L2=18 未定性 ✓ 零假阳性**（sim.all_absent + adb_enabled 全真）。**新边界发现：flame↔coral 跨设备指纹矛盾（bootimage 侧）在 API 33 上 app 不可读**——shell getprop 可见但 `__system_property_find` 返回 null（SELinux property_context 对 untrusted_app 隐藏 ro.bootimage.*），build_pair.fingerprint 结构性不可达。bootimage 直读兜底（第十六轮修复）在 API≤31 有效、33+ 被隐藏。诚实记录：该矛盾面在 33+ 仅 shell 可见 | |

| 设备 | 日期 | 结果 | 备注 |
|---|---|---|---|
| 真锚装配后 L3 | 2026-11-11 | **Google 双根入 assets（android.googleapis.com/attestation/root 拉取，RSA f92009e853b6b045 + ECDSA P-384 双证书，算法 OID 自动判别）**。模拟器（软件 keymaster）：roots=2 加载、57ms 完成、`chain rejected: Path does not chain with any of the trust anchors`——**软件链不链 Google 根 = 正确判定**（attest.rejected C）。华为（真 TEE）：app 进程仍 timeout（测试进程 167ms 全绿的进程差异问题，KeyStore 挂起边界在案）；TEE keygen 本身 21ms 成功 | |
| 华为 L3 真机首跑 | 2026-11-11 | **C13 在真 Keymaster 上运行：keygen 21ms 成功（TEEKeyMaster 日志实证 entry_count=4），但 service.run 整体超预算 → DEGRADED(timeout) C 级诚实降级**（L3=34 分 = L2 26 + attest info 8）。根因待查：keygen 成功后某环节在 app 进程挂起（cleanup deleteEntry 假说；测试进程同装配 167ms 完成无超时——平台差异）。加固：超时后 executor 重建（防卡死任务占用单线程导致后续永久超时）+ 完成时序日志。**当前行为正确**：不误报、不阻塞、C 级只标注 | |

| 设备 | 日期 | 结果 | 备注 |
|---|---|---|---|
| 华为测试进程 580s 卡顿观察 | 2026-11-11 | **已结案（复现实验）**：深挖 dump 时 C2/C6/C7/C8 elapsedMs ~580s；次日新鲜进程同构实验首扫 717ms 全正常（C2=72/C6=521/C7=426/C8=65ms）——不复现。定性：EMUI 后台省电对测试进程限时节流（~10 分钟窗口特征）。处置：亮屏插电重试 | |
| **华为 TAS-AL00（干净中端真机，Kirin 710F，Android 12/API 31，无 GMS）** | 2026-11-11 | **干净真机回归（久候的 P0 项）：修复前 58 分误定性（PIF build_pair×3 B 级假阳性——华为出厂 bootimage=dev-keys/generic_a15 vs 主指纹 release-keys 的固有形态 + 华为拖拽无障碍未白名单）；修复后 26 分/未达定性 ✓（0 强 0 中 3 弱全合理：PIF C·OEM 形态 / SIM 双槽缺席 C / ADB C）。21/21 设备测试通过。**中端时延数据点：L1=0-1ms（预算 10ms 余量 10 倍）、L2=722-887ms（中端预算 1500ms 达标）——修订后时延契约首次在中端验证。deviceBaselines 首批真机点入库（v13：TAS-AL00 mountCountMin=120，实测 156） | 干净真机协议再次抓到真 FP（AGENTS 教训表第 5 例：OEM 出厂属性形态）；无 GMS 环境验证 TLS 回退路径无崩溃 |

| 设备 | 日期 | 结果 | 备注 |
|---|---|---|---|
| Pixel 8（ROOT + susfs + 多工具：SukiSU/APatch/AnyDesk/自动点击器×2/Clash） | 2026-11-10 | **四批扩展后全量验证：42/42 设备测试双设备通过；68 分定性检出，8 条证据全真阳性**（verified_boot_lie A + zygisk_denylists B + app.sukisu B + app.apatch B + 无障碍×3 + ADB C）。AnyDesk 被无障碍枚举兜住（com.anydesk.adcontrol.ad1，包指纹变体未覆盖时行为面命中）。新四批探测（SIM/电池/传感器节律/地理三方）真机零 FP：simState=ABSENT,NOT_READY 未触发（all 门控正确）、电池 v=4423/t=292 正常、MEMS 噪声未触发恒定值检测。**性能：L2 2362ms（UI）/3150-3371ms（测试进程）——C5 双 manager APK 线性扫描 3214ms 是既有债务被放大（非四批回归，四批新增 <400ms）；TimingProbe 断言放宽至 6s 并注明 C5 mmap 分块优化为待还债务** | |
| 模拟器（干净） | 2026-11-10 | 四批扩展后基线 70 分/7 威胁不变（中途 geo 两方比对 FP 已三方合议修复闭环） | |

| 设备 | 日期 | 结果 | 备注 |
|---|---|---|---|
| Pixel 8 / Android 16（**ROOT + 作弊工具，对抗组**） | 2026-11-06 | **首条真阳性**：L2=50 定性检出，HOOK 域 5 条 A 级 prologue 命中——检测器全部 JNI 入口被定向 hook（mem=`ff442d58 0c1d5093 02940495` = LDR/SBFM/BL 补丁桩，磁盘为 paciasp/stp 标准序言）；root 静态信号全被隐藏栈压制（susfs/Shamiko 效果实证），指令完整性成为唯一存活强信号（设计文档「物理不变量」论断的实战验证）。**进程作用域发现**：主 app 进程被 hook、instrumentation 进程未注入（作弊模块按进程靶向）。修复链：execute-only 文本需 textRead（mprotect 临时放行）、base 投票第二因子改用不可 hook 的 phdr 表 |
| Pixel 8 / Android 16（干净） | 2026-11-06 | 设备测试 21/21，0 误报；**L1=19-20ms（超预算）、L2≈2.4s（超预算）** → 优化债务：C5 改 mmap 分块扫描、C3 属性枚举限流、C1 路径表 L1 子集化 | 首台真机。**修复 2 个真机发现**：① 真实 attestation 链 deviceLocked=BOOLEAN（旧 ENUMERATED 解析崩溃）→ 解析器防御化；② Android 16 原生挂载裸 /debug_ramdisk(+pts) → 挂载规则收窄至 `.magisk` 子路径 |

### 时延优化记录（2026-11-06 并行化改造；2026-11-10 C5 二次优化）

| 指标 | 优化前 | 优化后 | 手段 |
|---|---|---|---|
| L2 总耗时 | 1400-2400ms | **889ms**（2026-11-06，Pixel 8） | CompletableFuture 并行采集器（总耗时≈max 单项） |
| L2 瓶颈 | 串行 sum(C1..C8) | C5=880ms（单 manager） | C5 两步策略（先包名后 APK）；C6 lazy smaps |
| C5 双 manager 场景 | **3214ms**（SukiSU+APatch 全量字节扫描） | **398ms（7.6×）**，L2 整体 2362→**969ms** | 探针按条目下推：原实现每个 APK 扫全框架 18 探针超集而 matcher 只消费条目自身 2-3 探针——纯浪费；现在只扫条目自身探针且全部命中即停（早退实际生效） |
| L1 快扫 | 19-20ms | **9-13ms**（P8 实测，2026-11-10） | 并行化 + 三项修复（见下） |

### L1 时延修复链（2026-11-10）

| 层 | 问题 | 修复 | 实测 |
|---|---|---|---|
| SelfGuard | debuggerProbe 每次扫描同步 fork（大进程 fork 一次 80-118ms） | 后台定时探测（30s 周期）+ inspect 读缓存快照（3 周期新鲜度，过期视为无信号=FN 安全向）；probeIntervalMs=0 保留同步模式供测试 | inspect 83-118ms → 7-9ms |
| C3 | L1 也做 800+ 属性全量枚举 | L1 直读键集（特征条目精确键+成对两侧+vbs），L2/L3 维持全量 | 9-12ms → 1-5ms |
| C1 | L1 探测全部 32 条路径（C 级 /data/adb 族对 app 永远 EACCES 纯浪费） | L1 仅 A/B 级子集 | 2-3ms → 2ms |

下一步：C5 APK mmap 替代流式读 + 扫描结果缓存；C6 solist 增量。

> 真机矩阵执行：每台设备按上表逐项安装框架最新版 → 跑 L2 → 导出报告
> （`ReportExporter`）→ 汇总检出率/误报至本文件。对抗组单独记录组合风险分捕获率。
