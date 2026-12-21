# 假阳性核准体系（FP Certification）

> 原则（AGENTS）：**漏报可恢复，误报毁信任**。本文件把「干净零阳性」从临场手工动作固化为可重复的核准流程。
> 诞生背景：2026-11-12 小米 Android 16 首测抓出两个系统性 FP 族（HyperOS overlay ×24、solist 竞态 ×12，98 分误定性）——证明干净矩阵扫描必须自动化、强制化。

---

## 一、三层证据链

FP 核准 = 三层证据全部成立。任何一层不成立即核准失败。

### L1 输入源核验（静态确定性）

**原理**：每个探针的触发条件是其 OS 级输入的纯函数。干净设备上逐项证明输入缺席 = 结构性不可能误报——比「跑了没报」更强的证据。

| 探针族 | 输入源 | 干净设备核验方式 |
|---|---|---|
| C5 特征库 app.* | 安装包（PackageManager + `<queries>`） | `pm list packages` 逐前缀 grep |
| C3 属性 / C10 qemu/avd | 系统属性 | `getprop` 键级核验（注意键存在≠触发，值条件也要核） |
| C1/C2 路径与挂载 | 文件存在性 / mountinfo | `ls` 指定节点；mountinfo overlay 的 **upperdir 指纹**核验 |
| C10 传感器 | SensorManager | `dumpsys sensors` grep goldfish |
| C11 无障碍 | ENABLED_ACCESSIBILITY_SERVICES 串 | `settings get secure` + 白名单比对 |
| C9/C6 内存/线程 | /proc（native 读） | （动态面，由 L2 覆盖） |
| C9 D-Bus 默认端口 | 27042 上的监听与应答 | ⏳ 未入脚本。手工：`printf "\0AUTH\r\n" \| nc -W 2 127.0.0.1 27042` 须输出 `Connection refused`（2026-12-16：TP 假服务的残留污染过一轮核准，见「FP 事件响应闭环」） |

`scripts/fp_certify.sh` 第 1 段自动执行全部核验并打印 PRESENT/ABSENT；任何 PRESENT 于干净设备 = 核准失败，先修探针再谈扫描。

### L2 干净矩阵扫描（动态零阳性）

**设备 × 合法状态矩阵**，每格跑一次 instrumented 全扫，findings 必须完全落在机型基线内。

**判定门槛**（全设备通用）：
1. **0 条 A 级** finding
2. **0 条非预期 B 级**（基线 `testHarness` 内的构造性 TP 除外，如 automation.instrumented）
3. verdict = **Inconclusive**（conclusive=false）
4. riskScore ≤ 机型基线 `maxScore`

**机型基线**（`scripts/baselines/<model>.json`）：记录该机型已定级的合法 OEM/测试形态 findings。**基线外任何 finding = 核准失败**。基线内条目消失 = WARN（基线漂移，需复核定级是否仍成立）。

**合法状态矩阵**（FP 高危正常形态；每项须在 ≥1 干净设备上核准过一次才视为覆盖）：

| 状态 | 为什么高危 | 已核准 |
|---|---|---|
| ADB 调试开 + USB 连接 | 开发者常态；screenshare.adb_enabled(C) 姿态 | ✅ Pixel4/小米 A16（2026-11-12） |
| 无 SIM（WiFi 平板/备机） | sim.all_absent(C) | ✅ 同上 |
| 无障碍开启（TalkBack/密码管理器/OEM 车联、截图） | automation.unknown 误伤 OEM 服务 | ✅ 小米 carlink（华为 pasteboard 2026-11-11）、小米 screenshot（2026-12-15，`2607DRA18C` 首次跑即基线外 ×1 → 入白名单后 PASS） |
| OEM 出厂 overlayfs（/product /oem /system 系） | mount.overlay 误定性 | ✅ 小米 A16（2026-11-12 根因修复） |
| GPU 栈运行时加载（Adreno 等） | solist/maps 竞态 | ✅ 小米 A16（同上） |
| 企业/隐私 VPN 开 | network.vpn_active(C) | ✅ Redmi 13C 5G `23124RN87C`（2026-12-16）：Clash TUN 在线时产出 `network.vpn_active`(C)，所连 WiFi 配有代理时另有 `network.proxy_set`(C)，无其它新增。关闭态：Clash 退出、代理撤掉后同机 `fp_certify.sh` PASS ×2（36 分 / Inconclusive / 8 条 = 基线） |
| WiFi 配置了 HTTP 代理 | network.proxy_set(C) | ✅ 同上 |
| Work Profile（userId≥10） | 容器路径误报 | ⏳（代码已豁免，待实测） |
| 深色 / 大字体（≥1.3） | UI 层（不影响 findings，视觉矩阵覆盖） | ⏳ HyperOS 受限，代码级保证 |
| 系统录屏 / 合法投屏 | screenshare.recording_active | ⏳ API 35 回调路径待实测（`addScreenRecordingCallback` 自 API 35 才存在；代码守卫 2026-12-14 由 34 更正为 35） |
| 高通/联发科图形栈设备 | 本 session Adreno 教训泛化 | 部分（1 台高通） |
| OEM 双开/应用分身（clone user） | virtual.clone_user 误伤合法单开 | ✅ P8 实造 CLONE 实证（TP）；C 级 weight-only 不参与定性 |
| **外接显示器/投屏激活（Chromecast/DeX/副屏）** | screenshare.virtual_display_posture/observed 误伤合法虚拟屏 | ⏳ **virtual-display-detect 起步**（2026-11-19）：legit-cast-oem 白名单置空 + 全部未匹配落 unknown C 级不参与定性；矩阵核验（≥2 厂商）前禁 B |

### 常规真机基线（2026-12-21 起）

| 设备 | 职责 | 通过条件 |
|---|---|---|
| Pixel 8 | 对抗组真阳性（TP） | 既有五项 ID 和等级全部命中，分数 ≥50 且已定性 |
| Redmi 13C 5G（`23124RN87C`） | 干净组误报（FP） | L1 通过，L2 无 A 级、无基线外发现，分数 ≤46 且未定性 |

两台可先后连接，使用同版主包和测试包，各自脚本退出 0 才通过。脚本参数是 ADB 序列号，`23124RN87C` 是机型名。Pixel 8 不参加干净组核准。两机任一缺席记待验，不能以其他机型或旧结果替代。

干净模拟器单独验证。Pixel 4、Redmi Note 17 Pro（`2607DRA18C`）及其他机型保留为扩展回归，缺席不阻塞常规核准。档案目录只用于匹配已连接的设备。跨厂商、旧 API 和 arm32 兼容性仍按专项证据判断。

### L3 分级审计（语义正确性）

每个 **A/B 级**信号必须能回答：「为什么该信号在合法环境物理不可能出现？」——写不出的降 C。

- 分级论证基准：`openspec/changes/archive/2026-11-10-close-detection-gaps/calibration.md`（设备类型边界表 §四）
- **新 A/B 级准入门槛**（两次 OEM 教训成文）：物理不变量论证 + **≥2 厂商矩阵实测**后才可定 B；A 级仅限指令字节/syscall 行为/keybox 供应链三类物理不变量
- OEM 形态发现新样本 → 先记入机型基线（C 级观察）→ 矩阵复现 → 才讨论升级

---

## 二、执行流程

### 何时必须跑

| 触发 | 范围 |
|---|---|
| 特征库版本变更 | 双机基线 + 干净模拟器 |
| 任何探针改动（collect 逻辑/分级/判据） | 双机基线 + 干净模拟器 + 受影响探针的 L1 专项 |
| 发版 tag 前 | 双机基线 + connected 套件 |
| FP 线上/实测事件 | 先排查受影响机型，修复后复跑双机基线及对应专项 |

### L2 样本有效性（FP、TP 共用）

两个脚本必须使用同一构建的主包与测试包。脚本只接受当次测试成功、标识匹配且唯一的 v2 报告。结束标记、发现数、逐项状态和汇总必须一致。C1 至 C12 各一次，全部 OK 才是完整样本。唯一允许的受限样本是 C4 明确记录 PLATFORM_LIMIT 且其余全 OK，输出会标明该限制，不能据此核准该门控通道。

覆盖异常、测试失败或日志不完整返回 3，单列为无效样本，不计入误报率、命中率或漏报率。仅完全没有本轮日志时自动重试一次。核对测试包版本、设备负载与能力页后重新运行，禁止放宽基线。有效样本继续按原规则返回 0（通过）、1（失败）、2（需要建档）。可用 `/bin/bash scripts/test_certify_scan.sh` 离线复测退出码。

### 命令

```bash
./scripts/fp_certify.sh <serial>          # 全流程：L1 → L2 → 基线 diff → 判定
./scripts/fp_certify.sh <serial> --new    # 新机型引导：打印 findings 供人工定级生成基线
```

### FP 事件响应闭环（模板化 2026-11-12 当天流程）

1. 核准失败 → **不得 commit/tag**
2. 根因分析（diag 测试取证，如 diagSolistVsMaps 先例）
3. 修复（判据重构/降级/白名单——附实证：包路径+分区标志、mountinfo upperdir、竞态实证）
4. 机型基线更新（新形态入 expected）
5. 复跑双机基线及对应专项，保留受影响机型的复验结果或待验说明
6. AGENTS Critical Lessons 表补录

**先排除测试者自己的残留（2026-12-16 教训）**：`23124RN87C` 的干净态核准有一轮报 `frida.dbus.port27042`(B)、52 分定性，来源不是探针，
而是此前同机做真阳性时起的假 D-Bus 服务没清干净——清理只杀了循环脚本，正在等连接的 `nc` 成了孤儿，下一次全扫时应答一次即退出。
基线外命中若落在刚做过 TP 的探针族上，先确认该探针的输入源确已消失，再分析探针。假服务的清理以**握手被拒**为准，
进程名 grep 不可靠（`ps -A` 的进程名在行尾，`grep -c "nc "` 恒为 0）。同机清空端口后 PASS ×2，记录见 REGRESSION「D-Bus 读预算与时延断言」。

### 判定输出

PASS 记录（score/conclusive/findings/时间）追加到 `docs/REGRESSION.md` 对应小节；FAIL 附证据向量。核准记录是发版 tag message「Verified」段的依据。

---

## 三、TP 正确性方法（已有配置用 `scripts/tp_certify.sh` 核准）

### 单机核准与配置迁移

TP 入口使用 Bash 3.2 和 Python 3.9+ 标准库。FP 入口仍使用原有依赖。先离线预检，接入设备后再核准。

```bash
for profile in scripts/tp-profiles/*.json; do
  /bin/bash scripts/tp_certify.sh --check "${profile}" || break
done
```

预检一次指定一个文件（仓库目前只有一个）。在线核准按序列号、原机型名、小写机型名依次选择第一个文件，核对 `model` 和可选的 `serial`。要求 JSON 对象无重复键、`mustHit` 是非空数组，同一 ID 只能声明一次，`minScore` 是 0–100 的整数，`mustConclusive` 是布尔值，false 表示不要求定性。保留 setup、recorded 和 notes 等说明字段。

旧档案若用 `app.ksu(B)` 指代 KernelSU-Next，请按设备实际配置改成 `app.ksunext(B)`。同时列两项表示两项都必须命中。完整 ID 和等级精确匹配，重复观测只抵一项。Pixel 8 原五项配置无需修改。

退出 0 表示全部门槛通过，1 表示有效报告未达门槛，2 表示有效报告无配置（含 `--new` 引导），3 表示解释器、配置、设备或扫描异常。无效报告优先退出 3。新机引导只列计划内的观测，已有配置只显示必检项和汇总。未列入公开清单的必检项用配置序号和等级表示。

FP 核准只证明「不冤枉好人」；「抓得到坏人」由 TP 侧保证，方法：

1. **对抗组设备** 使用 Pixel 8 完成常规 TP。13 目标矩阵另行记录专项覆盖。susfs + Shamiko 全开组合须有独立证明才可计算风险捕获率，目标 ≥85%，无样本时标为不可计算。
2. **官方 APK 正向验证**（DRVCAM 先例，2026-11-10）：官方样本装入干净设备 → 全链路命中（queries→C5→rule→ThreatMeta）→ 卸载 → **基线回落**（回落失败=有残留误报，双赢了 FP+TP 验证）
3. **构造性 TP 测试**：`automationInstrumentedProbeFiresUnderTestHarness` 模式——测试环境本身即真阳性场景，断言必中
4. 签名库条目 DEX 探针：每条目的探针字符串必须在**官方发布 APK** 中实测存在（防 Luckin-Coffee 式同名误报 + 防压缩构建漏检）
5. **真实 frida-server 只在可丢弃环境里跑**（2026-12-16 教训）：它以 root 运行时会把 frida-agent 注入 system_server——P8 上 16.5.7 让 system_server 两次 SIGSEGV。端口 / 协议类探针的真阳性必须拿真实二进制验证（假服务只能固定判据的实现），所以这类验证放模拟器或专用机；要在用户设备上跑，先说明可能导致软重启并取得同意

---

### 目标与案例计划

`scripts/tp_plan.json` v1 以目标短名和层次组成案例 ID，例如 `sukisu.install`。13 行与 REGRESSION「矩阵规格」一致。每行的 baseline 是历史版本索引，history 中 A 指 DETECTION_ACCURACY，R 指 REGRESSION。没有可独立归因的判据时，pending 写明缺口。不适用须提供 na 理由和 reference 依据。

| 层次 | 独立核实条件 | 预设观测 |
|---|---|---|
| install | 确认目标版本及对应管理器或模块已安装 | 指定包指纹或路径 |
| runtime | 确认目标已启用、在运行且具备该判据适用的环境 | 指定运行信号 |
| hidden | 满足运行条件，另有 susfs 与 Shamiko 同时全开的组合记录 | 该组合中仍可检出的指定信号 |

每个可判案例的 expect 列出全部需要的完整 ID 与等级，channels 列出依赖的采集器。maxApi 限定可验证上界。应提前核实具体形态，例如 ZygiskNext 的 zygiskd 端点。C4 受限时依赖该通道的案例无效。hidden 的 combo 引用独立组合门槛（至少 50 分且已定性）。单机五项、单个案例和组合分开统计。

### 采集与离线复核

在已配置的设备上，设置 SERIAL 为设备标识、OUT 为不存在的本地 JSON 文件。运行 `caffeinate -i /bin/bash scripts/tp_certify.sh "${SERIAL}" --record "${OUT}"`（macOS）。只核准时省略 `--record` 及文件名。脚本安装已有的 Debug 主包和测试包，调用一次 L2，只有完全没有本轮日志时才重试一次。不会安装目标工具或更改权限。新文件只含脱敏字段，发布前仍需人工核对机型与证据。

1. 保留采集的随机 run、日期、设备、两份 APK 的 SHA-256、method、coverage 和观测。plan 是按键排序后的计划 JSON 摘要，重放时须匹配，计划更新后用原版本回放旧样本。checks 是单机条件和逐项结果，hits 只留计划及五项固定锚点中的命中，count 是过滤前的总数。扫描无效时 coverage 为 INVALID，分数、定性和逐项结果为空。连接或安装失败无扫描样本。
2. 根据构建与生效配置补齐 policy（评分口径日期 YYYY-MM-DD）、rules 和 db（规则与生效库的正整数版本）。不要用打包版本推测已热更新设备的生效库。未知填 null。source 仅 device 进入实测，history、synthetic、negative 分别留作历史、构造和阴性对照。旧脚本摘要保留在历史文档，不能改标为当前格式的有效报告。
3. 按预先确定的场景补充 cases，参见 `scripts/tp-samples/pixel8-20261221.json`。version 取具体版本或数字构建号，proof 用 `E-001` 这样的编号指向可复核的独立证据。enabled 指已确认运行，安装态可空。available 表示该形态所需通道可用，false 计无效。缺版本、引用、可用性或运行确认时留 null，计待验证。没有设备或没有案例时默认待验证。共用信号不能替代在场证明。
4. combination 默认 null。验证全开组合时填写 id 为 `susfs-shamiko`、susfs 和 shamiko 各自版本、full 布尔值与独立配置的 proof 引用。全开状态必须另行核实。证据编号只做定位，工具不验证证明内容或来源真伪。

以下命令不需要设备或网络，测试通过临时目录里的模拟 adb 运行。

```bash
python3 -B scripts/tp_matrix.py scripts/tp-samples/*.json
python3 -B scripts/test_tp_matrix.py
/bin/bash scripts/test_certify_scan.sh
openspec validate tp-validation-matrix --strict
```

表头三列列出各层曾出现的状态，分组明细才是同口径结果。按两份构建、评分策略、规则、库、设备与单机配置、覆盖和组合分组，版本不明的轮次隔离。目标按场景、案例、版本细分。run 相同的记录只计一轮，同一案例完全重复时合并，冲突或未知字段退出 3。单机分母只含退出 0 或 1 的实测轮次。目标覆盖按有有效案例的不同目标数除以 13，命中目标数按至少命中过一次去重。案例命中率只计全部预设项命中的轮次除以有效轮次。无效、待验证和不适用均不进入该分母。

“独立确认运行”列出组内至少一轮有具体版本、独立证据引用且 enabled 为真的 runtime 目标，跨轮去重。逐轮明细同时展示设备运行事实与探针判定。守护进程在运行时仍可能有平台门控、子探针适用条件不明或缺少独立判据。只有可判定的案例进入运行态实测覆盖。

组合捕获只看已独立确认的有效组合轮次是否达到分数和定性要求，按未取整比例比较 85%。分母为空显示不可计算。该门槛只适用于对应组合，不能从安装态或单机通过率外推。


### APatch 诊断回放（APD-FR-004）

使用配套的新主包和测试包。将 SERIAL 设为目标设备的 ADB 标识，OUT 指向一个新的 JSON 文件，逐轮执行以下命令。普通 `--record` 仍写 schema 1。

```bash
caffeinate -i /bin/bash scripts/tp_certify.sh "${SERIAL}" --record-diagnostics "${OUT}"
python3 -B scripts/tp_matrix.py "${OUT}"
```

诊断模式仅在设备测试内请求一次附加摘要，与原 L2 报告共用一轮扫描和同一份日志快照。主报告无效仍退出 3。摘要缺失、重复、截断或与发现冲突时诊断不可用，单机核准沿用原结果。UNKNOWN 需看 MISSING、INVALID、NO_RESULT 或 SCAN_INVALID 原因，不能计为漏报。不要从历史记录补造诊断。优先用新读者回放，回滚工具前先停用新选项。

`python3 -B scripts/tp_matrix.py scripts/tp-samples/*.json` 可同时读取两种样本。schema 1 显示诊断未知并沿用原统计。schema 2 新增 `apatchDiagnostic`，显示进程架构、结果、原因、可选错误号、环境和通道证据引用。不要用设备优先架构替代进程架构。

新记录的 context 默认 unknown。依据独立环境记录填写 ordinary（普通应用）或 authorized-control（已有授权的专用对照）。channelProof 用 E-编号指向独立的通道可用证据。不可从返回值、管理员进程或安装指纹推断授权。原有 cases 仍须独立补齐。只有实际版本、在场、启用、环境和通道均核实的运行案例才按 MATCH 或 NO_MATCH 分别计入命中和未命中。缺可信诊断或证明时待验证，未执行、不支持或明确不可用时无效。各环境和实际进程架构分开统计，诊断不改变单机、安装或组合门槛。

## 四、边界与后续

- CI 目前仅 host 测试（.github/workflows/ci.yml）——设备 FP 任务需 device runner，列为后续
- `deviceBaselines`（签名库字段）是**产品内** too_clean 数据源，与本文 QA 基线（scripts/baselines/）语义分离，勿混用
- HyperOS 类注入受限机型：核准走 instrument 路径（不依赖 UI 点击），已兼容
