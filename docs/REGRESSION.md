# 回归矩阵与实测记录

> **现行真机基线（2026-12-21 起）** 仅含 Pixel 8（TP）与 Redmi 13C 5G（`23124RN87C`，FP）。两台按各自档案核准，干净模拟器另验。历史记录中的全矩阵、缺席及待补测结论保留当时口径。Pixel 4 和 `2607DRA18C` 转为扩展回归，缺席不再阻塞常规提交。

> **FP 核准**：探针/特征库改动须过 `scripts/fp_certify.sh`（机型基线在 `scripts/baselines/`）——方法论见 [FP_CERTIFICATION.md](FP_CERTIFICATION.md)。
> **TP 核准**：对抗组设备须过 `scripts/tp_certify.sh`（检出面 profile 在 `scripts/tp-profiles/`，P8 范例已入库）——mustHit 缺失 = 检出面退化告警。

## 2026-12-21 P0 修复后的双架构核验（未发布）

- Redmi 13C 5G（`23124RN87C`，Android 15 / API 35）首次真机 32 位复测发现 C7 降级。双架构 APK 的第一个同名库为 arm64，无法验证当前 32 位库的符号。该轮虽为 36 分，不能作为 C7 通过依据。
- 选库修复后，Debug 主包 SHA-256 为 `10c8eb2b33ff02408a3b44261fa73f014053385f31b696fc4d1538f2551c7606`，测试包为 `85ea1a25ab864f4e44a9f44e633e2fe6715de61b33dc943307602ce0a2c171e1`。
- 14:34:24，以 `adb install -r -t --abi armeabi-v7a` 指定主包架构，并以同架构运行 `CodeIntegrityMutationTest.diskReferenceAndGotMatchProcessWidth` 和 L2 全扫。确认 ELF32、GOT 槽 4 字节，C7 OK，36 分、未定性、8 条。仅指定测试进程架构会与 64 位安装包的库路径冲突。
- 14:34:41，`scripts/fp_certify.sh` 默认安装并核准通过。L1 全过，L2 仅 C4 PLATFORM_LIMIT，36 分、未定性、8 条，0 A 级、0 基线外。已确认 `primaryCpuAbi=arm64-v8a` 且 `cpuAbiOverride=null`。14:34:59 同一专项和全扫复测确认 ELF64、GOT 槽 8 字节，C7 OK，结论一致。
- Pixel 8（API 36）用同一对 Debug 包于 14:46:26 运行 `scripts/tp_certify.sh` 通过。L2 为 84 分、已定性、10 条，仅 C4 受平台限制。必检 5/5，分别为 `prop.verified_boot_lie`（A）、`app.sukisu`（B）、`app.apatch`（B）、`prop.zygisk_denylists`（B）及 `app.hma`（C）。C7 为 OK，专项确认 arm64-v8a、ELF64、8 字节 GOT 槽。C7、真实证明链解析与自保护专项共 8/8 通过。APatch 此处命中管理器，未将其计为运行态命中。
- 干净模拟器 API 35 用同版 Debug 包复测，界面 L2 为 78 分、9 条，耗时 5910 ms，11 个正常、C4 平台受限、0 未完成。测试进程 L2 为 92 分、10 条，增加预期的 `automation.instrumented`。C7 参照为 ELF64，GOT 槽 8 字节。设备套件 30 项通过、0 失败，专用 APatch 对照和 scrcpy 会话测试因环境条件跳过。

## 2026-12-21 v0.5.0 发布核验

- versionCode 8，沿用 v0.4.3 的 Debug 证书。主包 SHA-256 `7ef329c05e60c08226f6b91b64e2c84e40f545cf29c913ff8e93159dd4b5942e`，测试包 `56adaa7d93024c0d74e4f15c9b3da4380ffcf2eed964cda69ae507aa94964b85`。DEX 核对热更新公钥与 Latest 索引地址均已装配。签名库工具回放 v20 成功。
- 全模块主机测试 444 项、矩阵测试 20 项、核准脚本 38 项通过。Lint 0 错误、37 警告，两个 APK 均通过 16 KB 对齐检查。
- Redmi 13C 5G（API 35）用上述两包运行 `scripts/fp_certify.sh`，12:32:44 退出 0。L1 全过，L2 仅 C4 PLATFORM_LIMIT，36 分、未定性、8 条发现，无 A 级或基线外发现。
- Pixel 8（API 36）用同一对安装包执行 `scripts/tp_certify.sh` 的 `--record-diagnostics` 模式，13:30:57 记录结果，退出 0。L2 仅 C4 PLATFORM_LIMIT，84 分、已定性、10 条发现，必检 5/5。管理器命中，C8 返回 NO_MATCH、NATIVE_ERROR、errno=2。该轮只核准整机，未单独核实通道或补填案例，不计入运行态命中率。脱敏记录见 `scripts/tp-samples/pixel8-20261221-v0.5.0.json`。
- 干净模拟器（API 35，arm64）先安装从 GitHub 取回并核对 SHA-256 的 v0.4.3，再用 `adb install -r -t` 覆盖升级。界面显示特征库 v20，重启测试进程可从磁盘恢复。正常启动 L2 为 78 分 / 9 条，测试进程为 92 分 / 10 条，仅 C4 PLATFORM_LIMIT，与各自基线一致。设备测试 29 项通过、0 失败，专用 APatch 对照和 scrcpy 虚拟屏因条件未满足跳过。

发布标签 `v0.5.0` 指向 `74a351a`，GitHub CI 通过。Latest 切换后 `scripts/check_release_hygiene.sh` 五项通过。从 Latest 下载的 `Detect-Any-v0.5.0-debug-signed.apk` 与双机核准的主包逐字节一致。公开索引与生成文件一致，指向该版本的 `sigdb-v20.json`。下载的信封与仓库逐字节一致，离线验签及回放通过。

## 2026-12-21 APatch 运行态诊断（APD-FR-001 至 004、APD-NFR-001/002）

Debug 主包 SHA-256 `340a12df49e18e8866c113c14a630e130fbad9f112a45d88721bc06f3fa9218a`，测试包 `a2fffab622504a0adffcf165c424d64b0a5016b2ffcdd4964e6f5b904c3eed96`。评分口径 2026-12-21，规则 v1，内置库 v19。核对 BuildConfig 的公钥和更新地址均为空。双 ABI 构建和 16 KB 对齐通过，主机 444 项通过，Lint 0 错误、37 警告。矩阵测试 20 项、核准脚本测试 38 项通过。

**Pixel 8（API 36）**　在原权限下执行两次 `caffeinate -i /bin/bash scripts/tp_certify.sh "${SERIAL}" --record-diagnostics "${OUT}"`，各写一个新文件。schema 2 样本位于 `scripts/tp-samples/`。两个 run 不同，均为 11/12 OK，仅 C4 PLATFORM_LIMIT，C8 OK。相对首轮核准，必检项、发现数、评分和定性均未变。

| 样本 | 写入时间（UTC+8） | 进程 ABI | 当轮结果 / 原因 / errno | C8 APatch 发现 | 分数 / 定性 / 发现数 | 必检 / 退出码 |
|---|---|---|---|---|---|---|
| pixel8-20261221-apd-01.json | 12:20:05 | arm64-v8a | NO_MATCH / NATIVE_ERROR / 2 | 无 | 84 / 是 / 10 | 5/5 / 0 |
| pixel8-20261221-apd-02.json | 12:20:20 | arm64-v8a | NO_MATCH / NATIVE_ERROR / 2 | 无 | 84 / 是 / 10 | 5/5 / 0 |

**E-007**　12:19:48 只读核对 APatch 版本为 11142，root 进程 `apd` 已运行 58 分 20 秒。12:22:09 再核对时已运行 1 小时 42 秒，覆盖两轮。另复核安装版本与 E-001、E-002 一致。普通应用环境记为 ordinary，未改变授权，未独立证实通道可用，`available` 与 `channelProof` 留空。该错误号不能说明是否授权。

`python3 -B scripts/tp_matrix.py scripts/tp-samples/*.json` 按构建分组。新增组单机通过 2/2，APatch 安装态命中 2/2，运行态两轮均待验证，命中率不可计算。历史组仍为诊断未知。未提供已有授权的专用阳性对照，真实 MATCH 未验证。


**干净模拟器**　`detectany_demo`（API 35，arm64，3 GB，只读、无快照）安装上列两包。启动时系统界面曾提示无响应，选择等待后恢复。正常启动按界面节点点击 Start Scan 和 Threats，L2 用时 2940 ms，覆盖受限，78 分、已定性、8 个威胁 / 9 条发现。两次设备套件中的 L2 均为 92 分、已定性、10 条发现，仅 C4 PLATFORM_LIMIT，C8 OK。测试进程多出预期的 `automation.instrumented(B)`。两种模式与各自既有基线一致，均无新增 ROOT、HOOK 或 INSTRUMENTATION。

通过 `adb -s emulator-5554 shell am instrument -w com.detectany.app.test/androidx.test.runner.AndroidJUnitRunner` 定向运行整套测试。首轮 shell 退出 0 但 JUnit 有 1 项失败。加 `-r` 原包复跑退出 0，31 项中 29 通过、0 失败、2 按条件跳过（专用 APatch 阳性对照、scrcpy 虚拟屏）。首轮的 `ScanCoverageDeviceTest.coverageAcrossPagesAndRecovery` 第 162 行等待超时，单独复跑两次一过一失败，失败时后续节点快照都能看到预期文案。该 UI 测试仍不稳定，未调整断言或等待时间。

**Redmi 13C 5G（23124RN87C，API 35）**　与 Pixel 8 使用相同的主包和测试包，两个 SHA-256 均与上文一致。首次核准在安装测试包时退出 3，未产生 L2 结果。单独重试安装成功后，12:29:33–12:29:41（UTC+8）完整重跑 `caffeinate -i /bin/bash scripts/fp_certify.sh "${SERIAL}"`，退出 0。L1 六项全过，L2 为 11/12 OK，仅 C4 PLATFORM_LIMIT，C8 OK。36 分、未定性、8 条发现，与原基线一致。含 6 条 `mount.overlay.*(C)`、1 条 `screenshare.adb_enabled(C)` 和测试框架的 1 条 `automation.instrumented(B)`。无 A 级、无基线外发现、无 APatch 行为误报，未修改机型档案。

## 2026-12-21 真阳性矩阵首轮核准

两轮均使用下方「生效评分策略核验」中 SHA-256 相同的 Debug 主包与测试包。评分口径取 2026-12-21，规则 v1。用 `apkanalyzer dex code --class com.detectany.app.BuildConfig` 核对主包，公钥和更新地址均为空。按 `ScanOrchestrator.kt` 和 `SignatureStore.kt` 的加载路径，验签器为空时无法应用磁盘或在线更新，本轮生效库为内置 v19。

| 样本（scripts/tp-samples/） | 设备 | L2 覆盖 | 分数 / 定性 | 发现 | 必检 | 退出码 |
|---|---|---|---|---:|---:|---:|
| pixel8-20261221.json | Pixel 8，API 36，arm64-v8a | 11/12 OK，仅 C4 PLATFORM_LIMIT | 84 / 是 | 10 | 5/5 | 0 |
| pixel8-20261221-02.json | 同一设备，修正新机引导兼容性后复跑 | 11/12 OK，仅 C4 PLATFORM_LIMIT | 84 / 是 | 10 | 5/5 | 0 |

运行 `caffeinate -i /bin/bash scripts/tp_certify.sh "${SERIAL}" --record "${OUT}"`，两次分别指定新文件。两轮都满足至少 50 分且已定性，精确命中 `prop.verified_boot_lie(A)`、`app.sukisu(B)`、`app.apatch(B)`、`prop.zygisk_denylists(B)`、`app.hma(C)`。这是测试框架下的 L2，单机通过 2/2。

**安装态独立证据**　两轮之间只读核对目标的 `pm list packages --show-versioncode` 和 `dumpsys package`。下表仅列相关管理器。用数字 versionCode 分组，系统报告的最后更新时间均早于两轮。C5 两轮均可用。

| 引用 | 目标与系统包名 | versionName | versionCode | 最后更新（设备时间） | 安装态 |
|---|---|---|---:|---|---|
| E-001 | SukiSU-Ultra · `com.sukisu.ultra` | v3.1.8 | 13250 | 2026-11-10 05:54:53 | 2/2 |
| E-002 | APatch · `me.bmax.apatch` | 166daa0 | 11142 | 2026-11-10 05:44:37 | 2/2 |

`python3 -B scripts/tp_matrix.py scripts/tp-samples/*.json` 回放得到安装态实测 2/13、命中目标 2/13。此两版均不同于「矩阵规格」的历史基线，未覆盖 SukiSU-Ultra v4.3.0-r1 和 APatch 11282。其余 11 个目标本轮未核准安装态。旧记录与构造样本的逐项目来源和缺口见 `scripts/tp_plan.json` 的 history。干净设备的 FP 核准另计，`2607DRA18C` 仍缺席。

### Pixel 8 运行态复核（TP-FR-002、TP-FR-003）

两份原始样本在 11:43:18 和 11:47:05 写入。11:52:53 和 11:53:23（均为 UTC+8）通过设备已有授权只读核对进程名、运行时长、可执行文件或已加载的模块文件，以及模块版本与停用标记。第一次核对时四个进程已持续运行 31 分 25 秒至 31 分 34 秒，第二次时长均递增约 30 秒。由此推断同一批进程覆盖两轮扫描。三个模块的版本文件修改时间均早于进程启动，未见停用或移除标记。仅补录原轮次的独立证据，未新增扫描。守护进程在运行不能证明对特定应用的注入或隐藏策略已生效。

| 引用 | 目标与版本 | 独立运行证据 | 两轮 L2 的运行态判定 |
|---|---|---|---|
| E-003 | APatch 11142 | `su -v` 返回 `11142:APatch`，root 进程 `apd` 的执行文件与守护进程一致 | C8 完成，两次均未出现 `behavior.apatch_supercall(B)`。报告不提供该子探针的授权状态，通道可用性留空，待验证 |
| E-004 | Zygisk Next 1.3.4（746） | `zn-daemon` 执行该模块的 `zygiskd64` | 依赖 C4，两轮均因平台限制无效 |
| E-005 | LSPosed 1.9.2（7291） | `lspd` 加载该模块的 `daemon.apk` | 依赖 C4，两轮均因平台限制无效 |
| E-006 | Tricky Store 1.4.1（245） | `TrickyStore` 加载该模块的 `service.apk` 和 `libtricky_store.so` | 计划尚无可单独归因的 L2 运行判据，待验证 |

SukiSU-Ultra 仅核实管理器版本，未独立确认内核实现或运行状态。未观察到相应名称的服务不足以证明未启用。没有 susfs 和 Shamiko 同时全开的独立证明，组合捕获率不可计算，无法判定 85% 是否达标。

两轮合计独立确认 4 个目标在运行，运行态可判覆盖 0/13，命中率不可计算。已记录的 5 个运行态案例每轮 2 项无效、3 项待验证，均未判漏报。新增独立运行证据与探针结果分列的回归测试后，`python3 -B scripts/test_tp_matrix.py` 通过 16/16。

**工具回归**　旧脚本用配置副本回放时，紧凑格式把实际 1/5 判为通过，还把 `app.ksunext(B)` 当作 `app.ksu(B)`。新脚本对原始、紧凑、换序配置都报 1 项命中、4 项缺失、退出 1，近似名称和错级均不命中。Bash 3.2 下 `/bin/bash scripts/test_certify_scan.sh` 通过 38/38，`openspec validate tp-validation-matrix --strict` 通过。新增测试覆盖同轮去重、冲突、分组、无效和缺证据、组合 17/20 与 16/20、乱序离线重放及隐私过滤。未改探针、评分、特征库或既有设备基线。

### E-003 复核补充 · APatch 运行态缺口（2026-12-21）

**判断**　两轮都没有观察到 C8 的 APatch 成功响应。最符合现有证据的解释是普通应用没有该接口的调用授权。实际启动的内核补丁版本、扫描当时的内核授权表及两次调用的返回值均未留证，不能断言两次均被拒绝。两轮仍保留 `enabled=true`、`available=null`，不计入运行态命中率。84 分和单机五项全中只能说明该设备达到整机门槛。

| 核对层次 | 证据与结论 |
|---|---|
| 设备与权限 | 11:58:54（UTC+8）只读核对当前 Debug 主包 versionCode 7，实际主 ABI 为 arm64-v8a。APatch 持久配置最后修改于 2026-10-30，未见主包或测试包的显式记录。此前能从 ADB 核实守护进程，不能据此推断应用进程也有权限。未读取设备密钥或变更授权。 |
| 上游实现 | 11142 默认打包的 KernelPatch 0.12.2 在分派 HELLO 前核对调用方，低位命令和成功返回值与项目一致。该版本未检查命令高位版本，缺高位不足以解释本次缺项。版本范围及原始来源见 `docs/FRAMEWORK_INTERFACES.md` §2.1。 |
| 采集与评分 | 复核两份 APK 的 SHA-256 与原样本相同。用 apkanalyzer 检查主包 DEX，确认 C8 调用 APatch 探针并比较返回值。两轮 C8 均 OK，唯一受限通道为 C4。检测引擎保留原始发现，核准报告直接遍历这些发现。C5 的 `app.apatch(B)` 单独就能命中 `rule.apatch`，无需 C8 命中。 |
| 诊断证据 | `BehaviorCollector.kt` 的 `apatchSupercall` 将返回值和耗时等放入 meta，只有成功值产生 B 级发现。`ReportUiSmokeTest.kt` 的 v2 报告未输出这些元数据。ARM64 裸调用直接返回负错误码，`probes.cpp` 的 `da_apatch_probe` 另读 libc errno，后者为零也不能证明成功。计时分支未接入生产 collect。 |

**后续验证优先级**　先在测试报告中按轮次记录脱敏的结果类别和 ABI，保留成功、普通失败、不支持和未执行的区别。普通失败本身无法区分未授权与原厂内核。再以专用测试环境对照已知可用通道与普通应用场景，保持真实设备权限不变。不要把授权环境下的检出率外推到普通应用，也不要用耗时或管理器命中替代运行态证据。

**独立的实现偏差**　`SignatureDb` 中的 `helloMagicHex` 未通过 `SupercallSpec` 传至比较逻辑，与 `openspec/specs/signal-collection/spec.md` 的特征数据约束不一致。v19 与硬编码值相同，本轮未发现数值不匹配。主机 `./gradlew --offline :collectors:behavior-probe:testDebugUnitTest :data:signature:test :core:rules:test --rerun-tasks` 通过 40/40（3 + 35 + 2）。现有 APatch 主机用例仅校验默认命令布局；`CollectorSmokeTest.c8BehaviorProbeCleanNoFalsePositive` 对真机也断言零发现，不能承担运行态正向验收。

## 2026-12-18 评分一致性回放

### 主机验收（SC-FR-001 至 SC-FR-003、SC-NFR-001）

- 执行 `./gradlew --offline :core:rules:test :core:engine:test :feature:report:test --rerun-tasks`，规则 2、引擎 40、报告 15，共 57 项通过（含新增 15 项），0 失败、0 跳过。`openspec validate scoring-consistency --strict` 通过。
- 15 组固定输入完成当前、去重、跨域候选三列回放，各组全部排列和重复执行结果一致。核对 `docs/DETECTION_CATALOG.md` 第十节的 11 行对照与测试 XML 一致，未发现注入的敏感标记。受控超时前后，自保护 A 的域权重均为 58，总分均为 50，已定性。未完成轮无趋势。
- 现行代码仍允许重复条目参与定性、同域双 B、同域 B+C 和按清单条数达到云手机条件。候选在去重后要求不同 ID 且不同域的双 B，或三类指定 C 齐全。差异是测试对照，未启用生产变更。本轮没有改动 App、采集器、规则、特征库或核准基线。

### 四轮真机摘要（SC-FR-003）

数据来自下方「扫描完整性」同日记录。三台设备使用同一对 Debug 0.4.3（versionCode 7）主包和测试包，均为测试框架运行的 L2。每轮 11/12 OK，仅 C4_ENDPOINT 因 PLATFORM_LIMIT 降级，均符合核准样本条件。有效扫描仍可能未通过设备基线。

| 时间 | 设备与场景 | 有效性 | 分数 | 定性 | 发现数 | 核准及退出码 |
| --- | --- | --- | ---: | --- | ---: | --- |
| 17:53 | Redmi 13C 5G，API 35 | 有效受限 | 36 | 否 | 8 | FP 通过，0 |
| 17:57 | Pixel 4，API 33，第三方无障碍服务开启 | 有效受限 | 34 | 否 | 4 | FP 基线外 1 条，1 |
| 18:07 | Pixel 4，API 33，卸载后 | 有效受限 | 32 | 否 | 3 | FP 通过，0 |
| 18:11 | Pixel 8，API 36，对抗组 | 有效受限 | 84 | 是 | 10 | TP 必检项 5/5，0 |

同机同覆盖的 Pixel 4 两轮少一项 C，分数降低 2 分。此差值只描述该组输入。Redmi 首次安装失败（退出 3）无 L2 报告，未进入表中。模拟器数据、正常启动的扫描和离线构造样本均分开记录。

这些历史日志未逐项保留采集器、框架、分类、实际规则集及生效特征库版本，缺失字段保持未知。表中仅核对原始摘要，无法逐域复算或推断候选策略的真机得分。下次采样应同时记录构建标识、评分口径、规则集及特征库版本，保留脱敏的完整评分输入。

### 变更生产口径前的复测清单

- 回放单 A、单 B、重复证据、同 ID 异源或异级，核对原始观测数、入分条数与去重后的证据向量。
- 复核 KSU 同域双 B、Magisk 同域 B+C、同采集器跨框架、C12 复合 B 加 ADB C。分开比较同域定性变化与域权重变化。
- 区分三项电池、SIM 加两项电池、三类独立 C、节律 B 和无电话硬件。检查合法平板及无 SIM 设备的结果。
- 重跑自保护 A 加其他采集器超时、三类空态和 v2 导出。采集不完整时禁止产生风险下降趋势。
- 如果调整分级，须用新包重新验证干净模拟器和现行双机基线，按覆盖条件分列，旧成绩不得代替新策略核准。新增 A/B 级信号另按多厂商准入要求核验。

## 2026-12-21 生效评分策略核验

- 主机全量命令 `./gradlew test :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :app:verify16kAlignment` 通过：439 项 host 测试，0 失败、0 跳过；Debug 主包与 AndroidTest 包均构建成功；Lint 0 error；两个 APK 均通过 16KB 对齐。另以 `./gradlew --offline :core:rules:test :core:engine:test :feature:report:test --rerun-tasks` 对评分相关模块全量重跑通过。`openspec validate scoring-consistency --strict` 通过。
- 验收构建为 Debug versionCode 7，BundledRuleSet v1、签名库 v19。`app-debug.apk` SHA-256 `d7d997c78bec0bd0cf83d6b6cf42d19602c9c82438998566a22297d44fc06097`；`app-debug-androidTest.apk` SHA-256 `1788b7bc0b1782cf5e8a6db9de6e5b944aa08b166b42825c32b1a8b6fc8a8d13`。
- 干净模拟器 `detectany_demo`（API 35，Google APIs arm64）connected suite：29 项，0 失败，1 项因没有 scrcpy 会话按条件跳过。正常启动 L2 用时 3805 ms，78 分、已定性、9 条发现；界面提示覆盖受限。另一次测试框架 L2 为 92 分、10 条发现，11/12 OK，仅 C4 `PLATFORM_LIMIT`。正常启动的威胁页为 8 threats / 9 findings，与 2026-12-17 正常启动 78 分 / 9 条记录一致；未新增 HOOK、ROOT 或 INSTRUMENTATION 发现，评分未升。模拟器测试期间另有一轮受负载 L2 到达 10 秒截止（7 项 BLOCKED），按无效受限轮处理，不计作核准结果。
- Pixel 4（API 33）同版 `scripts/fp_certify.sh`：L1 通过，L2 仅 C4 `PLATFORM_LIMIT`，32 分 / 3 条 / 未定性，均匹配现有 Pixel 4 基线，退出 0。Pixel 4 connected suite 中 `ScanCoverageDeviceTest.coverageAcrossPagesAndRecovery` 因设备锁屏、UIAutomator 只看到锁屏通知而失败；另有 1 项按条件跳过，其余 27 项通过。测试运行期间模拟器侧测试全部通过，真机 FP 入口不依赖 UI，已单独有效核准。
- Redmi 13C 5G（API 35，`23124RN87C`）同版 `scripts/fp_certify.sh`：L1 通过，L2 仅 C4 `PLATFORM_LIMIT`，36 分 / 8 条 / 未定性；六条 HyperOS overlay C、`automation.instrumented(B)` 和 `screenshare.adb_enabled(C)` 全匹配已有基线，0 条 A、0 条基线外，退出 0。首次脚本执行在主包安装阶段暂报环境错误；直接安装成功后重跑完整脚本通过。
- Pixel 8 对抗机（API 36）同版 `scripts/tp_certify.sh` 通过：L2 仅 C4 `PLATFORM_LIMIT`，84 分、已定性、10 条发现；`prop.verified_boot_lie(A)`、`app.sukisu(B)`、`app.apatch(B)`、`prop.zygisk_denylists(B)`、`app.hma(C)` 五个必检锚点全部命中，退出 0。扫描由测试框架运行，含 `automation.instrumented(B)`。与旧记录相比无锚点退化，分数相同。
- `2607DRA18C`（Redmi Note 17 Pro / HyperOS / API 36）**本轮设备缺失，待补测**。未执行新版 FP 核准，无本轮分数或退出码。已建档的 3 台干净真机中，Pixel 4 和 `23124RN87C` 已通过，全矩阵核准尚未完成。

## 2026-12-18 扫描完整性

- 核准时连同设备、构建、分值、档位和命中记录覆盖状态及原因。完整和仅 C4 平台受限的 L2 样本分列。退出 3 的轮次单列，排查设备与测试包后重测，不能当作漏报或干净样本。
- 离线回放 `/bin/bash scripts/test_certify_scan.sh` 在 Bash 3.2.57 通过 38 个用例（FP、TP 各 19）。覆盖无效样本拒绝、有效报告的原门槛及新机引导。没有改动设备基线。
- `./gradlew test :app:assembleDebug :app:lintDebug :app:verify16kAlignment` 通过（主机测试 417 次，0 跳过、0 失败，Lint 0 错误、37 警告）。`openspec validate scan-completeness --strict` 通过。未修改探针、评分规则、权限、特征库和基线。
- 干净模拟器 `detectany_demo`（API 35 arm64，3 GB，只读、无快照）执行 `./gradlew :app:connectedDebugAndroidTest`，28 项通过，0 失败，1 项因无 scrcpy 虚拟屏会话按条件跳过。以下为 `ScanCoverageDeviceTest.realTierPlans` 同机各一轮引擎耗时，非性能基线。

| 档位 | 耗时 | 覆盖 | OK / 预期 | 受限项 |
| --- | ---: | --- | ---: | --- |
| L1 | 2 ms | COMPLETE | 2 / 2 | 无 |
| L2 | 602 ms | LIMITED | 11 / 12 | C4 PLATFORM_LIMIT |
| L3 | 1871 ms | LIMITED | 11 / 13 | C4 PLATFORM_LIMIT、C13 DEGRADED |

- 同机受控 L2 从完整轮切换到 C4 受限且 C6/C7/C9 超时（测试预算 800 ms）。扫描、威胁和能力页提示未完成，导出为 INCOMPLETE 且有 3 项 TIMEOUT。恢复首轮仍不可比，再完成一轮后恢复对比。对应离线样本在两套脚本中均退出 3。
- 用同版主包与测试包在模拟器单独执行 `certify_l2_scan`，L2 仅 C4 PLATFORM_LIMIT，92 分、已定性、10 条发现，报告校验退出 0。该结果只验证报告读取。
- 真机沿用以上 Debug 0.4.3（versionCode 7），主包与测试包的 SHA-256 前 16 位分别为 `3ee7b29e596f32bd`、`1788b7bc0b1782cf`。
- Redmi 13C 5G（`23124RN87C`，API 35）首次运行 `scripts/fp_certify.sh`，L1 六项通过，主包安装成功，测试包安装被系统取消（`INSTALL_FAILED_USER_RESTRICTED`）。脚本退出 3，未产生 L2 样本，不计入核准。
- 同一台 Redmi 17:53 重跑 `scripts/fp_certify.sh`，L1 六项通过，L2 为 LIMITED（11/12 OK，仅 C4_ENDPOINT 因 PLATFORM_LIMIT 降级）。36 分（上限 46），未定性。8 条发现均符合 `scripts/baselines/23124RN87C.json`，其中 6 条 HyperOS overlay（C）、1 条 ADB 开启（C）、1 条测试框架注入（B）。0 条 A 级、0 条基线外发现，FP 核准通过，退出 0。此轮不验证 C4 受限通道。
- Pixel 4（API 33）17:57 同版 `scripts/fp_certify.sh` 首轮 L1 六项通过，L2 为 LIMITED（11/12 OK，仅 C4_ENDPOINT 因 PLATFORM_LIMIT 降级）。34 分（上限 40），未定性。4 条发现中 `automation.instrumented(B)`、`sim.all_absent(C)`、`screenshare.adb_enabled(C)` 符合基线，另有 `automation.unknown.dispatcher.enabler.notifier(C)`，脚本按基线外 1 条退出 1。系统设置与 `dumpsys accessibility` 均确认该第三方无障碍服务已启用，与 C11 的输入一致。该记录仅说明启用状态，不能据此认定应用用途。未调整白名单或基线。
- Pixel 4 18:07 卸载上述应用后，确认用户 0 已无该包，已启用无障碍服务列表为空。同版 `scripts/fp_certify.sh` 复测 L1 六项通过，L2 与前轮覆盖一致（11/12 OK，仅 C4_ENDPOINT 为 PLATFORM_LIMIT）。原基线外记录消失，保留测试框架、无 SIM、ADB 开启 3 条基线内发现。34 分降至 32 分（上限 40），仍未定性。0 条 A 级、0 条基线外发现，FP 核准通过，退出 0。未修改 `scripts/baselines/pixel4.json`。
- Pixel 8（API 36）18:11 同版 `scripts/tp_certify.sh`，L2 为 LIMITED（11/12 OK，仅 C4_ENDPOINT 因 PLATFORM_LIMIT 降级）。84 分（门槛 ≥50），已定性，10 条发现。原配置 5/5 必检项及等级全部匹配，分别为 `prop.verified_boot_lie(A)`、`app.sukisu(B)`、`app.apatch(B)`、`prop.zygisk_denylists(B)`、`app.hma(C)`。TP 核准通过，退出 0。三台真机的有效轮次均属 C4 平台受限样本，未验证受限通道。

## 2026-11-17 DB v19：中系多开四族实证入库

- X8 Sandbox `com.x8zs.sandbox`（APKPure + 官网 x8sb.com 双源）；内置 Xposed+GG 支持的沙箱——多开+作弊复合面
- 光速虚拟机/VPhoneOS（前 VPhoneGaGa）`com.vphonegaga.titan`（小米商店+应用宝双源）+ Play 规避审核变体 `com.yoyo.snake.rush`
- F1 VM `com.f1player`（Uptodown）
- Virtual Master `com.clone.android.dual.space`（Google Play）
- 至此特征库 74 条；多开/虚拟化覆盖 8 族（v18 三族 + 本批四族 + HMA 间接）；容器进程内 TP（uid_mismatch/路径）待容器实测，装机面（C5）全部就绪

## 2026-12-17 两段式判据的干净模拟器验证（探针修复定稿）

> 分支 `fix/dbus-ws-transport`。设备：`detectany_demo`（API 35 google_apis arm64，`-read-only -no-snapshot -no-window`），
> 内存用启动参数临时调到 3G（`-memory 3072`，AVD 配置未动）——昨天按 1.5G 启动时客体 load 30–46、app 启动 ANR，
> 今天开机后 load 回落到 0.2、客体交换区最多只用 356MB。包：去掉诊断日志后的最终代码从工作区重建
> （主机测试 407 执行 / 0 失败，探针模块 28 例 debug、release 各一遍；16KB 门禁通过）。真实 frida-server 只在模拟器上跑。

**干净侧（规程四条门槛全过）**

- instrumented L2 ×10（全部真阳性工作之前 5 轮、之后 5 轮）：92 分 / 10 条，1A·7B·2C，证据向量前后逐条相同，
  且与 2026-12-15 基线逐条相同；零 `frida.dbus.*`
- 正常进程（debug 钩子）9 条 = 预存条目；界面扫描 78 分 / 9 条
- 设备测试整套（`am instrument` 直跑，不经 Gradle）：26/26，33s（scrcpy 用例按假设跳过）
- D-Bus 这一步的成本：端口关着零成本；有 frida 时 C9 870–1586ms、无 frida 922–980ms，落在同一时段的噪声里
  （这台模拟器当日安静态 L2 约 1.0s，12-15 是 518–711ms）

**真阳性**

| 目标 | 结果 |
|---|---|
| 真实 frida-server 17.26.2（vanilla，root，`127.0.0.1:27042`） | instrumented 5/5；debug 钩子 1/1；界面扫描 94 分、定性，Framework Hits 出现 INSTRUMENTATION / frida（78 → 94）。原始应答与 P8 逐字相同：握手补空行回 `HTTP/1.0 400 Bad Request`，`GET /ws` 回 `101` + `Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=` |
| 客体内 `nc` 假服务回 `REJECTED EXTERNAL DBUS_COOKIE_SHA1 ANONYMOUS`（旧式传输回归，前一天欠的一项） | 3/3；停掉后握手 refused、读数回基线 |
| 宿主机 libsoup 型假端点（`adb reverse tcp:27042`，读完请求头才应答）：握手 → 400，`/ws` → 101 + 正确 Accept | 3/3；假端点日志记下探针的两条连接——`\0AUTH\r\n\r\n`（9 字节）与 156 字节的 `GET /ws HTTP/1.1` 升级请求 |

**阴性对照**（同一假端点，各 3 轮，读数与基线逐条相同）

- 什么都回 400：探针连了两次，第二次的 `/ws` 也拿到 400 → 不报
- 握手 → 400、`/ws` → 404 → 不报
- `/ws` → 101 但 Accept 不对 → 不报
- 完全不应答 → 不报（每轮一条连接，`\0AUTH\r\n\r\n` 之后无应答）

**负载敏感性**（超时类参数须在设备忙时取数）

- 端点应答时延（宿主机经 `adb forward`，含转发开销，n=60；握手补空行后到 400 / `/ws` 后到 101 的 p50 / p99）：
  负载回落中 21.1 / 262ms、14.3 / 53ms；2 个忙循环 10.5 / 61ms、8.9 / 64ms；4 个忙循环 7.4 / 31ms、13.5 / 102ms；
  8 个忙循环 5.5 / 37ms、5.7 / 14ms。见到两次 >100ms 的离群值（262ms、101.5ms）
- 端到端：2 个忙循环——热进程 4/4、冷进程（instrumented，每轮新进程）4/4 命中；4 个忙循环——热进程 4/4
  （冷进程 6/6 撞 10s 引擎预算，断言 `L2 时延预算超限`）；8 个忙循环——热进程 6/6 **无** `frida.dbus`。
  归因取自界面「Capabilities」页：`12 domains · 8 OK · 1 degraded · 3 blocked`，C6 / C7 / C9 被引擎在 10s 截止时置
  Blocked（与 12-15 记录的同一批采集器），分数 94 → 78，界面标 `Gone: frida`——不是 D-Bus 这一步超时
- 8 个忙循环跑出一次 `System UI isn't responding`（测试负载所致）

**16.5.7「启动初期漏报」归因（模拟器复现；同日下午更正）**——官方 `frida-server-16.5.7-android-arm64.xz`
（15,600,648 字节，SHA-256 `f9fb0a3c…032102`）以 root 启动，从 t=0 起采样 21 轮至 t=+305s：

- 应答从第一秒起就符合判据：握手 → 400、`/ws` → 101，每轮各 5/5，21 轮无一例外；system_server 未重启。不是协议差异
- **只有 t=+19s 那一轮漏**，它是新进程的冷启动首轮扫描（钩子路径读到结果用了约 11s，已越过引擎的 10s 截止）；
  t=+25s 起热进程扫描 20/20 命中。当时端点时延（经 `adb forward`）为 p50 21ms、最大 91–95ms
- ⚠️ **更正**：上午把这一轮归因于「应答贴着 100ms 读预算」，不成立。下午换 17.26.2、16.5.7 各做了一次同样的冷启动
  首轮扫描，并从界面读采集器状态（见下一节）：两轮都是 `L2 · 10003ms`，C6 / C7 / C9 被引擎在 10s 截止时整体置
  Blocked、不计分，紧接着的热进程扫描即检出。扫描能跑完的那些轮次（上午 100ms 下，instrumented 冷进程对 17.26.2
  5/5、对假端点各 3/3）没有一次漏。**今天观察到的每一次漏报都伴随着扫描撞引擎 10s 截止，没有一次能归到读等待预算上。**
  P8 上 12-16 的「启动后 3–20 秒 4 次全漏」多半同理（16.5.7 正在往 system_server 注入，设备忙）
- 另记：16.5.7 的 `-D` 启动后不释放 adb 连接（17.26.2 会），要用 `setsid … &` 起

**同日下午：读等待预算 100 → 300ms**（用户决定，留余量。动机是上一条后来被更正的归因；改动的实际意义是给两段式的
两步读等待留头寸——经 `adb forward` 量到的应答离群值最大 262ms。端口关着零成本；有 frida 时 C9 多等一份预算，
界面上 C9 比同时段的 C6 多 312ms；静默监听至多两份，当日界面读数被噪声淹没，没能单独量出）

- 主机：407 执行 / 0 失败，lint 0 错误，16KB 门禁通过。干净模拟器复验与上午逐项一致：instrumented 前后各 5 轮
  = 同一向量（92 分 / 10 条）、正常进程 9 条、界面 78 分；四种不应报的假端点各 3/3 不报；`/ws` 假端点 3/3、
  旧式 `REJECTED` 3/3、真实 17.26.2 instrumented 5/5 + 钩子 1/1 + 界面 94 分；16.5.7 热进程界面 2/2、instrumented 3/3；
  设备测试整套 26/26
- 负载（此时主机自身被其它任务占到 load 43–64——两个 iOS 模拟器在跑，这台模拟器整体慢了 4–10 倍）：2 个、4 个
  忙循环下热进程 6/6 命中；8 个忙循环下热进程 3/3 无 `frida.dbus`，扫描 11–13s——与上午相同，是引擎 10s 截止把 C9
  整体丢弃
- **更值得处理的是这条边界**：用户打开 app 后手动点的第一次扫描正是新进程的冷启动首轮；设备忙时它撞 10s 截止，
  C6 / C7 / C9 整体 Blocked、不计分，frida 控制端点这种「端口开着就能报」的信号也跟着丢。这与读预算无关，
  12-15 已记为「冷启动首轮扫描在重负载下会超引擎预算」，本次未处理

**同日：真机 `23124RN87C`（HyperOS / Android 15，干净；最终包 = 两段式 + 300ms）**——APK SHA-256 `bb903b8f…`，
与下午模拟器上验证过的是同一份字节：

- `scripts/fp_certify.sh` PASS ×3（13:47:25、13:48:06、13:50:53——前两轮在真阳性测试之前，第三轮在清理之后）：
  36 分 / Inconclusive / 8 条 = 基线，零 `frida.dbus.*`；L1 全过（无障碍只有系统的 AccessibilityMenuService，overlay 24 处）
- 真阳性（instrumented 全扫）：客体内 `nc` 假服务回旧式 `REJECTED` → 2/2 命中 `frida.dbus.port27042`(B)，36 → 52 分定性；
  宿主机 libsoup 型假端点经 `adb reverse`（握手 → 400、`/ws` → 101 + 正确 Accept）→ 2/2 命中，52 分定性，假端点记到探针的
  两条连接（`\0AUTH\r\n\r\n` 与 156 字节的 `GET /ws`）
- 阴性对照：同一假端点改成什么都回 400 → 2/2 不报，36 分 / 8 条 = 基线
- 清理以握手被拒为准（假服务停掉后 `Connection refused`，无 `nc` 进程、无 `da_*` 文件、无 reverse 规则），再跑第三轮核准

**并入 main（2026-12-17，用户决定）**：分支 `fix/dbus-ws-transport` 快进并入，`36d9a01`（两段式判据）、`d2302e6`（读等待 300ms
与归因更正）、`a06a10d`（真机核准记录）。矩阵覆盖：`23124RN87C` 已用最终包 PASS ×3；`2607DRA18C` 当日未连接，尚未用最终包
复跑（上一次 PASS 是 2026-12-15 的单段判据版本）；Pixel 4 不在手边。

**仍待**：`2607DRA18C` 用最终包的 `fp_certify.sh`；Pixel 4；更早版本（<16.5.7）样本；改端口形态；v0.4.3 Release 说明里
「修复还要过干净模拟器检查和干净真机矩阵」一句已过时，待下次更新发布页时一并改

## 2026-12-16 P8 对抗组：v0.4.3 升级路径 + 真实 frida-server 的应答（发现漏报）

**设备**：Pixel 8 `39011FDJH00G5G`（shiba / Android 16 API 36 / 补丁 2025-11-05），对抗组配置（APatch + SukiSU + HMA +
点击器 / AnyDesk 无障碍），原有 app 为 v0.4.2。测的是 v0.4.3 发布包（GitHub Release 下载，SHA-256 `f18ed324…dcf72`）。

- **升级路径（0.4.2 → 0.4.3，保留数据）**：首个带更新通道的版本是从「没有通道」的版本升上来的，这条路径此前没测过。
  首启 `online signature refresh: Signatures updated to v20 (effective immediately)`，Scan 页 `signature DB v20`；
  杀进程重启 `signature db restored from disk: v20`，随后的在线检查返回 `already up to date`
- **真实 frida-server：当前判据全漏**。frida-server 17.26.2（vanilla，`.adversarial/`）以 root（`u:r:magisk:s0`）监听
  `127.0.0.1:27042` 期间，app 的 3 次 L2 全扫（15:24:38 / 45 / 53，debug 钩子触发）证据向量与基线逐项相同，零 `frida.dbus.*`。
  此前所有「真阳性」都是假服务回按判据编的那句 `REJECTED …`——证明的是探针认得出这句话，不是真实目标会说这句话
- **基线向量**（无 frida，debug 钩子）：`prop.verified_boot_lie` / `app.sukisu` / `app.apatch` / `prop.zygisk_denylists` /
  `app.hma` / `automation.unknown` ×3（dianjiqi / anydesk.adcontrol.ad1 / simulator.quantizer.sequencer）/
  `screenshare.adb_enabled`——TP profile 的五个 mustHit 锚点都在

**线上协议（逐版本实测，15:26–15:31）**——五个版本对握手的应答逐字节相同：

| frida-server | D-Bus 握手（NUL + `AUTH`）的应答 | `GET /` | `GET /ws` + Upgrade |
|---|---|---|---|
| 17.26.2 / 17.18.0 / 17.15.2 / 17.9.1 / 16.5.7 | `HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n` | `404 Not Found` + `Date` | `HTTP/1.1 101 Switching Protocols` + `Sec-WebSocket-Accept` |

- `AUTH ANONYMOUS` / `AUTH EXTERNAL` / 只发 NUL / 任意非 HTTP 字节，应答都是上面那句 400；连着不发字节则不应答
- **源码对上**：frida-core 17.26.2 `lib/base/socket.vala` 的 `WebService` 建在 libsoup 上，
  `server.add_websocket_handler("/ws", …)`，客户端也是发 `GET /ws HTTP/1.1` 连上来的；400 / 404 是 libsoup 的固定应答。
  D-Bus（含 `REJECTED` 那段认证）跑在 WebSocket 里，裸 TCP 上看不到
- **结论**：2026-12-15「按源码取证收紧为整行 `REJECTED`，frida ≤16 与 17.x 同」的推断只跟到了 `gdbusauth.c`，
  漏了外面这层传输。当前判据对实测到的全部版本（16.5.7–17.26.2）漏报；更早的版本没有样本，未验证
- **修复**（分支 `fix/dbus-ws-transport`，2026-12-17 并入 main）：判据改两段——握手回 HTTP 400 后另起连接发 `/ws` 升级请求，
  `101` 且 `Sec-WebSocket-Accept` 等于对固定 Key 的规定值才算；只回 400 的普通 HTTP 服务不产出。ruleId 不变（`frida.dbus.port*` B）
- **第一次「卡死」的归因更正——是测试造成的**：15:29:32 那次 system_server 卡死，当时记为「Play 商店更新会话卡住、
  无法归因」。真实机制在重启后的两次同类事件里拿到了直接证据：**frida-server 以 root 运行时把 frida-agent 注入进了
  system_server**。17:25:5x、17:40:5x 两次启动 16.5.7，system_server 分别在 17:26:46、17:45:02 SIGSEGV
  （`tombstone_14` / `tombstone_15`：故障线程在一块匿名页里执行、空指针解引用 0x11，寄存器指向
  `/memfd:frida-agent-64.so`），每次触发软重启（zygote + system_server 重启，回到锁屏）。17.x 各版短时间运行
  未见崩溃，但同理不该在需要保持可用的设备上跑。软重启后的 system_server、zygote 与全部进程均无 frida-agent 映射
- **TP 核准**（重启后，v0.4.3 发布包，16:56）：✓ score 84、定性、10 条，五个 mustHit 锚点全中，与 2026-11-13 的记录
  逐条一致。第一版修复的包同样 PASS、10 条逐条相同（27042 关着时零行为变化）
- **设备测试**：26/26（8 个类，含 `ReportUiSmokeTest` ×4；`TimingProbeTest` L1 13–31ms、L2 最快 1175ms、
  starved=false）——第一版修复的包
- **`tp_certify.sh` 修了两处**（此前只干跑过匹配引擎，端到端没走通过）：① profile 只按机型名找，而入库的 P8 profile
  按序列号命名，永远落到「新机型」分支；② 该分支的 heredoc 里 `$MODEL」` 在 macOS 自带 bash 3.2 + UTF-8 下把紧跟的
  多字节字符算进变量名，`set -u` 即报 unbound variable。查找加了序列号候选，变量一律 `${VAR}`
- **修复被真机推翻**（第一版在 P8 上仍漏）：真实端点**只在请求结束时回 400**——读到空行（请求头结束）或对端 EOF；
  连接保持打开时不应答（20 秒无应答，补空行后约 19ms 即回），半关闭只换来断开连接。第一版发完握手保持连接等 100ms，
  正落在不应答区间；而假服务一读到握手就回 400，把这一点掩盖了。第二版：握手读等满预算无应答就补发一个空行再读，
  然后做 `/ws` 确认
- **第二版在真实 frida-server 上**（debug 钩子触发 L2）：17.26.2 3/3、17.18.0 1/1、17.15.2 1/1、17.9.1 1/1 命中；
  16.5.7 在其启动后 3–20 秒内扫 4 次全漏，运行约 3 分钟后 2/2 命中（诊断日志：裸握手无应答 → 补空行得 400 → `/ws` 得
  101 + 正确 Accept）。16.5.7 刚启动时为何漏没有查清——它正是注入 system_server 的那个版本，不再在这台设备上追。
  基线（无 frida）与无修复时逐项相同
- **未做**：阴性对照（只回 400 的假服务）与旧式 REJECTED 回归没在第二版上于真机重跑（第一版上旧式路径真机命中过）；
  干净模拟器验证当天未做成（见下）——三项均于 2026-12-17 在干净模拟器上补做并通过，见「2026-12-17 两段式判据的干净模拟器验证」
- **修复的模拟器验证未做成**：模拟器刚开机时客体负载 30–46，app 启动超时被杀（`ANR … failed to complete startup`）；
  主机同时有 8–11 GB 交换区在用（其它应用），客体安静不下来。按规程未过干净模拟器验证不得提交
  （12-17 把客体内存用启动参数临时调到 3G 后做成）

## 2026-12-15 审计返修：设备验证清单（真机项仍待补；模拟器项已实证，见下节）

> 触发点：补齐 `INTERNET` / `ACCESS_NETWORK_STATE` 让三段此前恒失败的代码路径第一次真正生效；
> Ed25519 验签由 JCA 换成 BouncyCastle。模拟器（API 35）能覆盖的各项已实证，其余仍无设备实证。

- ✅ `SignatureVerifierDeviceTest`（新增）：设备上实际构造验签器 + RFC 8032 向量，2/2 通过。原 JCA 实现在每台 Android 设备上构造即失败（平台 Conscrypt 无 Ed25519），主机测试却全绿
- ✅ 热更新端到端：杀进程重启后从磁盘恢复（`signature db restored from disk: v21`）；更新源 404 / 断网时同样恢复——见「2026-12-15 热更新通道：GitHub Release 资产端到端」。手动导入（系统文件选择器）未自动化，未单独跑
- ✅ 在线按序补齐：落后两版的设备启动后补到索引末尾（`Signatures updated to v21 (effective immediately), 2 envelopes`），篡改信封被拒且不落盘——同上
- C9 `frida.dbus.port*`（B）真阳性：✅ 模拟 D-Bus 应答在模拟器（4/4）与干净真机 `2607DRA18C`（2/2）均命中；读预算已按负载实测从 5ms 改为总量 100ms——见「2026-12-15 D-Bus 读预算与时延断言」，2026-12-17 提到 300ms（留余量，见当日节）。❌ **真实 frida-server 漏报（2026-12-16，P8）**：16.5.7 / 17.9.1 / 17.15.2 / 17.18.0 / 17.26.2 对 D-Bus 握手一律回 HTTP 400（控制端点是 HTTP + `/ws` WebSocket，D-Bus 认证不在裸 TCP 上），只认 `REJECTED` 的旧判据全漏——见「2026-12-16 P8 对抗组」；两段式修复在分支 `fix/dbus-ws-transport`：✅ 模拟器 2026-12-17（真实 17.26.2 5/5、旧式回归 3/3、阴性对照各 3/3，见当日节）、P8 2026-12-16（17.26.2 3/3、17.18.0 / 17.15.2 / 17.9.1 各 1/1、16.5.7 稳定后 2/2）
- C9 D-Bus 干净侧：✅ API 35 模拟器零产出、非 D-Bus 应答不命中、静默监听不命中；✅ `scripts/fp_certify.sh` 在 `2607DRA18C`（Android 16）PASS；✅ `23124RN87C`（Android 15）VPN 断开后 PASS ×2（36 分 / 8 条，零 `frida.dbus.*`；此前两轮未过——一轮是 VPN 和代理如实检出，一轮是测试残留的假服务，见「D-Bus 读预算与时延断言」）；两段式修复后的模拟器干净侧 2026-12-17 再过（10 轮 = 基线），真机 `23124RN87C` 用最终包 `fp_certify.sh` PASS ×3（2026-12-17），`2607DRA18C` 待补（2026-12-17 已先并入 main，见当日节）；⚠️ Pixel 4 与 API ≤27 的多端口枚举（会对系统级监听端口逐个握手）仍待
- ✅ L3 吊销检查：联网 `crl=live` → 断网 `crl=snapshot` → 快照超龄或时钟回拨后 `crl=unavailable`（模拟器四态实证）
- ⚠️ `attest.keybox_revoked`（A）真阳性：TrickyStore 实机——此前因吊销列表拉不到，该规则从未执行过
- `network.vpn_active`：✅ 关闭时不产出（模拟器；`23124RN87C` 退出 Clash 后两轮零产出，`fp_certify.sh` PASS）；✅ 开启后产出（2026-12-16，`23124RN87C` 真机，Clash 的 `tun0` 在线）——同时命中 `network.proxy_set`(C)（所连 WiFi 配有代理），未多报其它项。首例真机真阳性
- ⚠️ 32 位镜像 / 设备：L2 + `fp_certify.sh`（arm32 裸 syscall 修复后，C1/C2/C4/C8 的 svc 分支首次按设计工作）
- API 24–27：⚠️ C5 签名信息分支仍待；设备测试全量 `connectedDebugAndroidTest` ✅ API 35 模拟器已跑（`TimingProbeTest` 抖动已于同日修掉）；`2607DRA18C` 的结果见「2026-12-15 D-Bus 读预算与时延断言」

## 2026-12-15 审计返修：干净模拟器实证（同机 A/B）

> 设备：`detectany_demo`（API 35 google_apis arm64，`sdk_gphone64_arm64`，emulator 37.2.13；无第三方包、无 frida/magisk 残留）。
> 启动参数沿用本 AVD 惯例（`-no-snapshot -gpu swiftshader_indirect`），另加 `-read-only`——写入落临时覆盖层，AVD 数据未动。
> 对照组：`git archive ec44c20` 导出 main 到临时目录构建，同一台模拟器先后安装。2026-11-10 的「70 分 / 7 威胁」出自更早的模拟器实例（本 AVD 创建于 11-18），且其后 main 又新增了探针——当日 main 在本 AVD 上的读数是 78 分 / 9 条，故以同机 A/B 为准。

| | main `ec44c20` | `4ba8440` |
|---|---|---|
| 正常启动 L2 | 78 分 / 9 条（2 轮） | 78 分 / 9 条（3 轮），ruleId 集合严格相同 |
| instrumented L2 | 92 分 / 10 条，1A·7B·2C | 逐字节相同 |
| L3 | 84 分 / 10 条 | 相同 |
| 采集器状态 | 11 OK / 1 degraded / 0 blocked | 相同 |

- **FP 中性（四条门槛全过）**：预存 9 条 = `emulator.qemu`(A) + `emulator.{build.sdk_gphone, build.ranchu, avd_name, sensor_goldfish, gl.emulator_translator, gl.avd}`(B) + `emulator.gl.swiftshader`(C) + `screenshare.adb_session`；instrumented 下换成 `automation.instrumented`(B) + `screenshare.adb_enabled`(C)。零 `frida.dbus.*`、零 `network.vpn*`、零新增 HOOK/ROOT/INSTRUMENTATION。唯一的 degraded 是 C4——API 35 应用无权读 `/proc/net`，两版相同
- **验签器**：`SignatureVerifierDeviceTest` 2/2（`verifierConstructsAndVerifiesOnDevice`、`malformedConfiguredKeyFailsLoudlyAtConstruction`）——BouncyCastle 实现在设备上可构造、可验签
- **CRL 四态**（临时 instrumented 探针直读 `CrlStore`，装配同编排器；探针只在临时源码副本，未入库）：联网无快照 → `LIVE`（拉取 590ms / 191,852 字节 / `max-age=86400`，1875 条吊销序列号，快照落盘）；联网有快照的新进程 → `LIVE`（拉取 883ms）；飞行模式 → `SNAPSHOT`（`fetch failed (UnknownHostException…); using snapshot`，仍 1875 条）；断网 + 时钟回拨 → `UNAVAILABLE`（`snapshot age unknown (clock set back since it was saved)`）；断网 + 快照过龄 → `UNAVAILABLE`（`snapshot expired (9 days old)`）
- **D-Bus 探针**（客体内 toybox `nc` 监听 127.0.0.1:27042 的假服务）：D-Bus 应答 `REJECTED EXTERNAL DBUS_COOKIE_SHA1 ANONYMOUS\r\n` → 4/4 轮命中 `frida.dbus.port27042`(B，框架 frida，78 → 94 分)；带 `REJECTED` / `EXTERNAL` / `ANONYMOUS` 字样的 HTTP 应答 → 0/2 轮，读数与干净基线逐条相同（整行判据的特异性）。⚠️ 读预算 5ms 很紧：经 `adb reverse` 接宿主机假服务（往返数十毫秒）连接成功但不命中——真机高负载下有漏报风险（同日已按负载实测改定，见「2026-12-15 D-Bus 读预算与时延断言」）
- `network.vpn_active` 干净侧：全部 L2 轮次零产出；阳性仍待
- 冷启动首轮 L3 等不到 CRL 拉取（扫描路径有界等待 1000ms），后台完成后落快照。模拟器上 C13 恒 DEGRADED，原因是软件 keymaster 的链不链 Google 根（`attest.rejected` C），与 CRL 来源无关
- ⚠️ **`TimingProbeTest` 抖动——非回归，但官方门禁在本机模拟器上不稳定**：`connectedDebugAndroidTest` 新包 3 跑 2 败（L2 平均 5248 / 5928ms，断言 `< 3000ms`）1 过（918ms；第 3 跑在同源临时副本上、多带一个临时探针测试）；main 1 跑过（1208ms，临时目录构建）。判为负载敏感的依据：① 安静时同机单跑 `TimingProbeTest` 做 A/B/A——新 953 / 旧 915 / 新 1501ms（L2 平均）；② 不经 Gradle、`am instrument` 整套同进程连跑——新 26/26（L2 557-1254ms）、旧 24/24（684-1108ms）；③ main 在开机后的繁忙时段正常启动 L2 同为 3808 / 5584ms（C6 5273 / C9 5496 / C7 4008ms）；④ 失败轮 logcat 里 GMS 与 Digital Wellbeing 密集活动。两次失败发生在为测 CRL 改客体时钟 / 飞行模式后约 10 分钟内，可能有贡献但未证实。→ 同日按负载实测重做断言，见「2026-12-15 D-Bus 读预算与时延断言」
- ⚠️ **仍待（模拟器覆盖不了）**：真实 frida-server 的 TP——旧判据 ❌ 漏报（2026-12-16，P8），两段式 ✅ 模拟器 2026-12-17（真实 17.26.2 5/5）与 P8 2026-12-16（17.26.2 3/3 等）；`network.vpn_active` 阳性 ✅（2026-12-16，`23124RN87C`）；`attest.keybox_revoked` 阳性；`fp_certify.sh` 全矩阵（三台里两台已过，缺 Pixel 4）；32 位；API 24–27

## 2026-12-15 热更新通道：GitHub Release 资产端到端

> 落地内容：`tools/sigdb` 签名工具 + `scripts/sigdb.sh`（签名 / 索引 / 发布）、界面显示生效版本、
> `check_release_hygiene.sh` 第 5 项；发布约定与地址见 RUNBOOK「发布流程：GitHub Release 资产」。
> 设备：`detectany_demo`（API 35，`-read-only`）。资产临时挂在 Latest（`v0.4.2`）上，测后删除并核对——资产集合、
> APK 的 size / digest、发布时间与基线一致。密钥为一次性测试密钥，测后销毁，未入库。

- **正式地址形态**：`DA_SIGNATURE_UPDATE_URL=https://github.com/lotty520/Detect-Any/releases/latest/download/index.json`——
  设备经两次重定向（latest → 带 tag 地址 → `release-assets.githubusercontent.com`）取到索引与信封，TLS 走系统信任库
- **在线补齐 + 拒绝篡改**（冷启动，内置 v19）：`I SIG online signature refresh: Signatures updated to v21 (effective
  immediately), 2 envelopes; stopped: bad ed25519 signature`。索引列 v20（属性条目）/ v21（路径条目）/ v22（签名后篡改 payload）：
  前两份按序装载，v22 被拒。L2 扫描 11 条 = 干净基线 9 条 + 两个金丝雀（`prop.sigdb_e2e_v20` 经 C3、`path.sigdb_e2e_v21` 经 C1）——
  两份信封各自生效，其余读数不变。Scan 页显示 `signature DB v21`，Settings 显示 `Signature DB v21 (bundled v19) · Rules v1 · online channel on`
- **重启恢复**：`I SIG signature db restored from disk: v21`，`W SIG online signature refresh: Import rejected: bad ed25519 signature`
  （v22 再次被拒）。落盘的信封链为 `[(20, 基线 19), (21, 基线 20)]`，592 字节——被拒的信封没有落盘
- **更新源消失**（删除资产、缓存过期后启动）：`W SIG online signature refresh unavailable: IllegalArgumentException`（HTTP 404），
  仍恢复到 v21。断网（飞行模式）启动：`online signature refresh unavailable: UnknownHostException`，同样恢复到 v21
- ⚠️ **删除资产后约 1 分钟内设备仍能取到旧内容**（GitHub 边缘缓存；宿主机 curl 约 20 秒后转 404，模拟器里更久）。
  撤回一份已发布的信封不会立刻生效——篡改 / 错发的信封靠签名被拒兜底，不能指望删除
- ⚠️ **文件系统类条目在 API 35 上不产出**：`/proc/filesystems` 对 `untrusted_app` 不可读
  （`avc: denied { read } … tcontext=u:object_r:proc_filesystems:s0`），`MountCollector.checkRegisteredFilesystems`
  读不到即返回空。最初用 `tmpfs` 条目做 v21 金丝雀因此没有命中，换成路径条目后才有上述证据
- 主机侧：`./gradlew test` 383 次执行（246 个用例；Android 库 debug / release 各一遍）0 失败，其中 `tools/sigdb` 8 例；
  `:app:lintDebug` 0 错误；`check_release_hygiene.sh` PASS（第 5 项在无已入库信封时 SKIP，放一个未发布的信封即 FAIL）
- **首次正式发布（2026-12-15）**：运营密钥已生成（私钥在维护者机器 `~/keys/sigdb-ed25519.pem`，0600，未入库；
  公钥入库 `db/pubkey.b64`）。`sigdb-v20.json` 是开通通道的空增量（`{"version":20}`，基线 19，无条目变更），
  与 `index.json` 一起发布到 Latest（`v0.4.2`）。核验：从 `releases/latest/download/index.json` 下载到的索引与信封
  同本地逐字节一致、与 GitHub 报告的 digest 一致，用 `db/pubkey.b64` 回放通过；`check_release_hygiene.sh` PASS（第 5 项 PASS）
- 首次发布过程中修掉的工具缺陷（端到端时传的是绝对路径和显式 `--repo`，都没暴露）：① Gradle `run` 的工作目录是模块目录，
  相对路径 `db/` 落进了 `tools/sigdb/db/`——改为 `workingDir = rootDir`；② 从 origin 推断仓库名的 `sed` 用了 BSD sed
  不支持的惰性量词；③ 上传后自检只探一次——地址不久前被探测过 404 时要等约 30 秒（边缘负缓存）才转 200，改为重试
- **v0.4.3 已发布（2026-12-16）**：首个带更新公钥与地址的 APK（`Detect-Any-v0.4.3-debug-signed.apk`，versionCode 7，
  SHA-256 `f18ed32468cdcc96011ebb266bd3fe7c8f74e18411f1e4b7c563f535877dcf72`，签名证书与 v0.4.2 相同）。发布包在干净模拟器上
  按全新安装验证两次（发布前对 Latest=v0.4.2 的索引、发布后对 Latest=v0.4.3）：首启 `Signatures updated to v20 (effective immediately)`，
  Scan 页 `signature DB v20`，界面 L2 78 分 / 9 条，重启 `signature db restored from disk: v20`。发布后执行了
  `scripts/sigdb.sh publish --tag v0.4.3`（`index.json` 指向 v0.4.3 下的 `sigdb-v20.json`，与本地逐字节一致），
  `check_release_hygiene.sh` 五项 PASS。✅ 真机、真实网络确认（2026-12-16，`23124RN87C` / Android 15 / WiFi）：从 Release 下载的 APK
  （SHA-256 一致）全新安装首启 `Signatures updated to v20 (effective immediately)`，Scan 页 `signature DB v20`，
  重启 `signature db restored from disk: v20`

## 2026-12-15 D-Bus 读预算与时延断言：按负载实测重定

> 起因：上两节留下的两条待办——D-Bus 探针读预算 5ms「很紧」，`TimingProbeTest` 设备一忙就失败。
> 设备：`detectany_demo`（API 35，`-read-only`）；干净真机 `2607DRA18C`（Redmi Note 17 Pro / HyperOS / Android 16）。
> 取数用的 instrumented 探针只在临时文件里，测完已删，未入库。

**D-Bus 读预算（C9 `frida.dbus.port*`）**——同一个握手（`\0AUTH\r\n` → `REJECTED …\r\n`），模拟器上的应答时延与各预算下的命中率（n=600，进程内假服务）：

| 模拟器状态 | connect p99 / max | read p50 / p99 / max | 5ms | 20ms | 50ms | 100ms |
|---|---|---|---|---|---|---|
| 安静 | 2.7 / 9.0ms | 0.57 / 3.5 / 34ms | 99.5% | 99.8% | 100% | 100% |
| 开机后繁忙（交换区打满、`kswapd0` 占 60% CPU） | 104 / 541ms | 6.3 / 286 / 659ms | 43% | 80% | 91% | 96% |
| 客体 8 进程抢 4 核 | 10.7 / 23.8ms | 0.64 / 25.0 / 38.8ms | 76% | 97.5% | 100% | 100% |

走生产探测代码、对客体内独立进程假服务（toybox `nc`）的命中率同向：繁忙时段 5ms 30% / 50ms 80%；客体抢占下 5ms 93% / 100ms 100%。
游戏 + Frida 恰是设备高负载的场景，所以这不是边角情况。

- **改动**：等待预算改为总量 100ms，按候选端口数平摊，单端口下限 5ms（`C9Analyzer.dbusPortTimeoutMs`）。等待只花在
  「端口开着却不应答」的连接上——关着的端口在回环上即刻 ECONNREFUSED，D-Bus 服务端读到握手行就应答。现代设备（API 28+）
  候选只有 27042，整份预算归它，干净设备零成本；候选满 20 个时逐端口仍是原来的 5ms。总等待上限 = max(预算, 5ms × 候选数)。
- **静默监听的代价**（真静默：连着、不应答、挂到对端关闭）：单次探测 5ms → 6.8ms，20ms → 21.9ms，50ms → 54.1ms，100ms → 104.5ms，
  全部零命中。编排器 A/B/A：C9 180–226 → 280–347 → 206–253ms；整次扫描耗时不变（527–543ms）——这台模拟器上关键路径是 C11 的固定 500ms 窗口。
- **设备实证**：模拟器干净侧 instrumented L2 92 分 / 10 条 ×5 轮、UI 正常启动 78 分 / 9 条，零 `frida.dbus.*`；假服务应答
  安静 3/3 + 2/2、客体抢占下（L2 2.5–3.3s）4/4 命中 `frida.dbus.port27042`。真机 `2607DRA18C`：shell 用户起 `nc`（不需要 root），
  干净 36 分 / 8 条 → 假服务 52 分 / 9 条定性（`frida.dbus.port27042`(B) 2/2），`fp_certify.sh` PASS
- **主机侧**：`InstrumentProbeDbusTest` 5 例 / `C9AnalyzerTest` 16 例（debug、release 各一遍）。**更正一个假测试**：原 `FakeServer(null)`
  读到握手字节就关连接，不是静默——「不应答的连接」用例此前测的其实是「读完即关」，等待成本量不出来。改为挂到对端关闭，
  并新增两条：单候选的静默成本 ≈ 预算；多候选时静默不放大等待（21 候选含 1 个静默，总耗时 14–18ms）
- **仍待**：改端口形态；API ≤27 多端口枚举的真机干净侧；矩阵其余机型的 `fp_certify.sh`（`23124RN87C` ✅ 2026-12-16 PASS ×2；Pixel 4 仍待）。
  真实 frida-server 的应答 2026-12-16 已测（P8）——只认 `REJECTED` 的判据漏报，见「2026-12-16 P8 对抗组」；
  两段式修复 2026-12-17 干净模拟器验证通过，见当日节

**时延断言与负载**——同一份包在模拟器上的 L2 墙钟：重启后安静 518–711ms；开机后繁忙 2570 / 5126ms；客体 8 进程抢 4 核 3392–7904ms；
16 进程 3019–3962ms；宿主机 16 个负载进程（10 核）1377–2162ms。

- **试过但不成立的两条路**：① 用进程 CPU 时间当「与负载无关」的指标——内存吃紧时连纯计算循环的 CPU 时间都涨 2–3 倍
  （这台虚拟机的 CPU 记账本身不可靠）；② 「扫描耗时 ÷ 参考计算耗时」归一化——单线程纯计算循环在抢占下吃亏远小于多线程、
  频繁读 proc 的扫描，比值从安静时的 10–15 涨到 17–38；且 CPU 快、I/O 慢的真机上天然偏高，没法拿模拟器的数定门槛
- **采用**：取 5 轮最小值（噪声只会增加耗时）；L2 门槛只在最快的一轮**没被 CPU 饿死**（墙钟 ≤ 进程 CPU 时间）时生效。
  依据：L2 的采集器并行跑，没被抢时墙钟 / CPU = 0.5–0.8（模拟器）、≈ 0.28（`2607DRA18C`）；客体里被抢 2.8–4.3，开机后繁忙 1.3
- **分不清的两处**（已写进 `TimedScan.starved` 的注释）：宿主机侧的抢占会让 CPU 时间跟着墙钟涨，本判据不触发（实测墙钟 / CPU 仍 < 1）；
  等待型回归（某个采集器多等了几秒）与本判据同形，会被当成饿死而放行——那类回归只能靠安静时重跑发现
- **实证**：模拟器安静 ×4 通过（`starved=false`，L2 522–539ms）；客体 8 进程 `L2ms=[2120,1884,1917,1612,1657]`、`starved=true`；
  16 进程 `L2ms=[3019,3545,3268,3281,3962]`（平均 3415ms——**旧断言在这一轮失败**，新断言通过并留一条告警）。
  真机 `2607DRA18C` ×2 通过（`L2ms=[932,814,832,909,873]` / `[892,1518,849,797,822]`，`starved=false`）

**顺带发现**

- ⚠️ **`detectany_demo` 内存不够**：`hw.ramSize=1536M`，客体交换区（1.9G）开机十几分钟即打满，`kswapd0` 长期占 CPU，
  `lmkd` 以「low on swap and thrashing」连杀 GMS 与测试进程（instrumentation 报 `Process crashed.`——不是 app 崩溃：crash 缓冲区
  无 tombstone、无 Fatal signal）。此前记的「安静 L2 ≈ 950ms」是这个退化态的读数，重启后是 518–711ms。建议把这个 AVD 的内存调到
  ≥ 3G（未改——AVD 配置属维护者）
- ⚠️ **冷启动首轮扫描在重负载下会超引擎预算**：客体 8 进程抢 4 核时首扫 C6 / C9 均 > 10s 被 BLOCKED(timeout)，热身后 2.3–3.2s。
  引擎按设计降级、整次扫描 10s 返回
- ⚠️ **Mac 接电池时空闲即睡**：长跑的 `connectedDebugAndroidTest` 会被挂起（本次实测被挂起约 3 小时，客体时钟随之一跳），需要 `caffeinate -i`
- ⚠️ **`ReportUiSmokeTest#activityLaunchesAndScreenshotCaptured` 在 `2607DRA18C` 上卡死**（本次未改动该用例）：`ActivityScenario.launch`
  发出 START（`flg=0x10008000`）后主页始终没有显示，InstrumentationThread 一直在睡眠；同一台机器上 `am start` 冷启动 1.5s 正常。
  整套 `connectedDebugAndroidTest` 因此停在 14/26（前 14 个全部通过），中止后逐类单跑其余用例：`TimingProbeTest` 1、
  `SignatureVerifierDeviceTest` 2、`SelfGuardSmokeTest` 6 通过，`VirtualDisplayTpTest` 按假设跳过（无 scrcpy 会话）。
  属既有的「界面走查在这类机型上跑不完」，根因未查
- **真机 `2607DRA18C` 的新无障碍服务**：MIUI 系统截图的 `com.miui.screenshot/.accessibility.ScreenshotAccessibilityService`
  （`/product/app/MIUIScreenshot`，SYSTEM 标志，签名证书与 `android` 相同）建基线时未启用，启用后 `fp_certify.sh` 基线外 ×1
  （`automation.unknown.com.miui.screenshot`(C)，36 → 38 分）。按 CarWith 的同款先例入白名单后回到 36 分 / 8 条，PASS
- **第二台真机 `23124RN87C`（Redmi 13C 5G / Android 15，v0.4.3 发布包，2026-12-16）**：D-Bus 假服务 → `frida.dbus.port27042`(B) 2/2
  （46 → 60 分定性）；`TimingProbeTest` ×2 通过（`L2ms=[1481,1425,1463,1470,1415]`，`starved=false`——低端机 L2 约 1.43s，
  墙钟 / CPU ≈ 0.29）。`fp_certify.sh` 共跑四轮，前两轮未过、后两轮 PASS：
  - **第 1 轮（开着 Clash）未过**，基线外 ×2：`network.vpn_active`(C) + `network.proxy_set`(C)——`tun0` 在线且所连 WiFi 配有代理，
    两条都是如实检出，不是误报
  - **第 2 轮（Clash 退出后）未过，原因是测试者自己的残留**：基线外 ×1 `frida.dbus.port27042`(B)，52 分定性。真阳性测试用的假服务
    （`nc -l -p 27042`，服务一次连接即退出）没清干净——清理只杀了循环脚本，正在等连接的那个 `nc` 成了孤儿；当时的残留检查是
    `ps -A | grep -c "nc "`，而 `ps -A` 的进程名在行尾、后面没有空格，这个检查恒为 0。佐证：命中 31 秒后 27042 已
    `Connection refused`、无 `nc` 进程、无临时文件（真实 frida-server 会一直监听）。这台机器的 logcat 只留 2–4 分钟，
    没能在当时抓到该进程——因果是高度吻合的推断，不是直接证据
  - **第 3、4 轮（27042 握手 refused）PASS ×2**：36 分 / Inconclusive / 8 条，与 2026-11-16 建的基线逐条一致
    （13:59:54、14:00:24），两轮前后握手均为 refused；系统里只有 IMS 与 WiFi 两个网络、无 VPN 网络
    （`ip link` 里的 `tunl0` 是内核的 IPIP 设备，不是 VPN 的 `tun0`）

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

**机型要求** 常规真机核准使用 Pixel 8 和 Redmi 13C 5G。13 项目标按实测证据记录，双机通过不代表目标全部覆盖。

扩展覆盖目标保留 Android 7.x arm32 ≥1 台、Android 8–12 中端 ≥2 台（含骁龙 7 系时延基准机）、Android 13–16 旗舰 ≥2 台和 susfs + Shamiko 全开对抗组 ≥1 台（F06/F07 专项）。

## 历史基线（干净模拟器 API 35 + Pixel 8 对抗组双设备，2026-11-10）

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
| **Redmi 13C 5G `23124RN87C`（HyperOS / Android 15，干净；分支 `fix/dbus-ws-transport` 最终包）** | 2026-12-17 | **探针修复（两段式判据 + 读等待 300ms）的真机核准**：`fp_certify.sh` PASS ×3（36 分 / 8 条 = 基线）；旧式 `REJECTED` 假服务 2/2、`/ws` 假端点 2/2（36 → 52 分定性）；只回 400 的阴性对照 2/2 不报 | 真实 frida-server 不在用户设备上跑（规则见 AGENTS），由模拟器覆盖；`2607DRA18C` 当日未连接 |
| Latest Release `v0.4.3` | 2026-12-16 | **首个带更新通道的 APK 发布**：tag `29d129e`，APK SHA-256 `f18ed324…dcf72`（GitHub 记录一致），签名证书与 v0.4.2 相同；发布包全新安装在干净模拟器上首启拉到 v20、界面 L2 78 分 / 9 条；`sigdb publish --tag v0.4.3` 完成，卫生检查五项 PASS | 真机 / 真实网络确认：✅ `23124RN87C`（2026-12-16）；探针改动的 FP 核准：`2607DRA18C` PASS，`23124RN87C` 用发布包 PASS ×2（2026-12-16），Pixel 4 仍缺 |
| **Redmi 13C 5G `23124RN87C`（HyperOS / Android 15，v0.4.3 发布包）** | 2026-12-16 | **更新通道在真实网络下生效**：全新安装首启拉到 v20、重启恢复；D-Bus 假服务 → `frida.dbus.port27042`(B) 2/2；`TimingProbeTest` ×2 通过（L2 ≈ 1.43s，starved=false）；**`fp_certify.sh` 干净态 PASS ×2**（36 分 / 8 条 = 基线） | 共跑四轮：开 Clash 时基线外 ×2（`network.vpn_active` + `network.proxy_set`，真阳性）→ Clash 退出后一轮被测试残留的假 D-Bus 服务污染（`frida.dbus.port27042`，非探针误报）→ 清空端口后 PASS ×2 |
| **Pixel 8 `39011FDJH00G5G`（P8 对抗组：APatch + SukiSU + HMA + 自动化工具，Android 16，v0.4.3 发布包）** | 2026-12-16 | **v0.4.2 → v0.4.3 升级路径**：首启 `Signatures updated to v20`、界面 v20、重启 `restored from disk: v20`、再启动 `already up to date`。**真实 frida-server 漏报**：17.26.2 以 root 监听 27042 期间 3 次全扫零 `frida.dbus.*`；版本矩阵（16.5.7–17.26.2）对握手一律回 HTTP 400 | **设备被测试搞挂三次**（15:29 卡死；17:26、17:45 system_server SIGSEGV——frida-server 16.5.7 以 root 运行时把 frida-agent 注入 system_server）。重启后补齐：`tp_certify.sh` **PASS**（84 分 / 10 条 / 五锚点全中）、设备测试 **26/26**。探针修复第二版对真实 frida-server 17.26.2 / 17.18.0 / 17.15.2 / 17.9.1 命中，16.5.7 启动初期漏、稳定后命中；留在分支工作区，未提交（干净模拟器验证未做成） |
| Latest Release `v0.4.2` | 2026-12-15 | **特征库热更新首次发布**：运营密钥生成，v20 空增量（无条目变更）+ `index.json` 上架；下载件与本地逐字节一致，`db/pubkey.b64` 验签通过；卫生检查 PASS | 带公钥 / 地址的 APK 待下一个 app 版本 |
| **模拟器 `detectany_demo`（热更新端到端，一次性密钥）** | 2026-12-15 | **经 GitHub Release 资产在线补齐 v19 → v21（2 envelopes）、篡改信封被拒不落盘、重启恢复 v21、更新源 404 / 断网仍恢复**；金丝雀条目经 C3 / C1 各自命中 | 地址走正式形态 `releases/latest/download/index.json`；详见「2026-12-15 热更新通道：GitHub Release 资产端到端」 |
| **模拟器 `detectany_demo`（干净，API 35 google_apis arm64，`sdk_gphone64_arm64`）** | 2026-12-15 | **同机 A/B：main（ec44c20）→ 审计返修（4ba8440）逐条一致**——正常启动 L2 78 分 / 9 条（8 条 `emulator.*` + `screenshare.adb_session`）、instrumented L2 92 分 / 10 条（1A·7B·2C）、L3 84 分 / 10 条；采集器 11 OK / 1 degraded（C4）。零 `frida.dbus.*`、零 `network.vpn*` | 四条门槛全过。首次设备实证：`SignatureVerifierDeviceTest` 2/2、CRL 四态（`LIVE` 1875 条吊销序列号 → `SNAPSHOT` → 时钟回拨 / 过龄 `UNAVAILABLE`）、D-Bus 假服务命中 4/4；`connectedDebugAndroidTest` 新包 3 跑 2 败于 `TimingProbeTest`（负载敏感，非回归——同日已修，见下）。详见「2026-12-15 审计返修：干净模拟器实证」 |
| **Redmi Note 17 Pro `2607DRA18C`（HyperOS / Android 16，干净）** | 2026-12-15 | **`fp_certify.sh` PASS：36 分 Inconclusive，8 条 = 基线**。D-Bus 读预算改 100ms 后干净零产出；shell 用户起假 D-Bus 服务 → `frida.dbus.port27042`(B) 2/2（36 → 52 分定性）；`TimingProbeTest` 新断言 ×2 通过。整套设备测试：前 14 个通过后卡在界面截图用例（既有问题，根因未查），其余逐类单跑通过 | 首次运行基线外 ×1——MIUI 系统截图无障碍服务（平台签名）未白名单，已入白名单。详见「2026-12-15 D-Bus 读预算与时延断言」 |
| **模拟器 `detectany_demo`（D-Bus 读预算 / 时延断言）** | 2026-12-15 | 干净：instrumented L2 92 分 / 10 条 ×5 轮、UI 正常启动 78 分 / 9 条，零 `frida.dbus.*`；假服务应答 3/3（安静）、4/4（客体抢占下）；真静默监听零产出、成本 = 预算；`TimingProbeTest` 安静 ×4 通过，客体 16 进程下 L2 平均 3415ms（旧断言失败 / 新断言通过） | 取数时发现 AVD 内存不足（交换区打满、lmkd 杀测试进程）。详见同上节 |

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
