# v0.5.0 检测项 Native 实现审计

2026-12-21 · 标签 `v0.5.0`（`74a351a`）· 特征库 v19，v20 信封未增加条目 · 规则 v1

**优先核对可能引起强误报的分支，再测量跨语言调用的成本。** L2 的 12 个采集器中，9 个存在经过项目 JNI（Kotlin 与 C++ 之间的调用接口）的路径。按 L2 发现 ID 或模板计，72/157 项（45.9%）的取证路径涉及 JNI。每一项最终都由 Kotlin 创建 `Finding`，证据归因和评分也在 Kotlin。当前没有测量各项耗时占比，不能从代码字节数或下表推断提速空间。

逐项明细见同目录 `NATIVE_AUDIT.csv`。用「域」「采集分层」「建议」筛选，每行列出真实等级、采集入口、特征依据、判定层、最佳规则、限制和源码位置。源码行号固定于此标签。**静态接线不能证明实机命中。** 设备证据见 `REGRESSION.md`。

## 范围与验收

- **NA-01 清单**　对齐 `DETECTION_CATALOG.md` 与生产配置。内置库按固定 ID 分开，另计直接写入代码的 ID。运行时拼接的路径、符号、端口等后缀按产出模板计一次。六个独立配置的成对属性 ID、四个证明异常名各自展开。同一发现的不同等级或多条采集路径合并。计数单位为清单行，不能用来表示独立算法数、可用率或检测率。
- **NA-02 分层**　按产生该项判断所需的数据追踪到采集入口。JNI 指决定性原始值来自自有原生接口，混合指联合使用平台数据或有两类路径，平台指通过 Kotlin、JVM、Android API 采集。Android 自身的底层实现、通用门控和同一采集器旁支不计入自有 JNI。仅用 JNI 做比较的项目在「判定层」单列。C1 基础路径只看 svc 结果，三路差异另列。C13 首发 API 的提前降级和拒绝策略依赖属性直读，其他证明项以证书等直接输入分类。
- **NA-03 建议**　每行只列一个先行动作。P0 为先审正确性或配置，P1 为优先做性能对照，P2 为测出瓶颈后再评估，保留为当前无迁移依据。P0 的 14 行归并为下文 6 组问题，并非 14 个已复现缺陷。
- **验收边界**　每个纳入的 ID 或模板恰有一行，定位可复核，已知缺输入与自比单列。没有改变采集、签名库、判定或评分，未做新的设备实测。此审计不批准实现迁移或变更分级。

## 分层汇总

| 域 | 行数 | JNI | 混合 | 平台 | P0 | P1 | P2 | 保留 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| C1 路径 | 35 | 34 | 1 | 0 | 0 | 0 | 0 | 35 |
| C2 挂载与文件系统 | 7 | 0 | 2 | 5 | 0 | 0 | 0 | 7 |
| C3 系统属性 | 15 | 14 | 0 | 1 | 0 | 0 | 0 | 15 |
| C4 端点 | 6 | 0 | 2 | 4 | 0 | 0 | 0 | 6 |
| C5 应用指纹 | 29 | 0 | 0 | 29 | 5 | 0 | 13 | 11 |
| C6 内存映射 | 6 | 2 | 1 | 3 | 1 | 4 | 0 | 1 |
| C7 代码完整性 | 3 | 0 | 3 | 0 | 2 | 0 | 1 | 0 |
| C8 内核行为 | 7 | 6 | 1 | 0 | 1 | 0 | 0 | 6 |
| C9 动态插桩 | 6 | 0 | 5 | 1 | 0 | 3 | 0 | 3 |
| C10 虚拟环境 | 15 | 0 | 0 | 15 | 0 | 0 | 0 | 15 |
| C11 环境与自动化 | 15 | 0 | 1 | 14 | 0 | 0 | 0 | 15 |
| C12 屏幕共享与输入 | 13 | 0 | 0 | 13 | 0 | 0 | 0 | 13 |
| C13 硬件证明 | 9 | 0 | 2 | 7 | 3 | 0 | 0 | 6 |
| SelfGuard 应用自保护 | 4 | 1 | 0 | 3 | 2 | 0 | 0 | 2 |
| 总计 | 170 | 57 | 18 | 95 | 14 | 7 | 14 | 135 |

全表 75/170 行（44.1%）采集涉及 JNI。L2 分母只含 C1–C12。C13 仅随 L3 调度。SelfGuard 由 `ScanOrchestrator.kt:277` 通过额外发现进入引擎，不重复计入 C7。全表保留两个没有声明输入的 C13 分支和两个 Debug 自比项，便于追踪限制。C1 的 33 条路径复用一个执行器，C5 的 29 个应用条目复用一套匹配器，两组记录都会放大按行计数的权重。

## 先核对这六组问题

下表保留 v0.5.0 的原始结论。后续修复、设备证据和发布验证范围见 `openspec/changes/archive/2026-12-21-fix-p0-detection-integrity/verification.md`。

| 顺序 | 代码事实与位置 | 风险和下一步验收 |
|---|---|---|
| 1 · C6 映射可见性 | `probes.cpp:364` 的自探针在映射建立后将可见标志初始化为 0。打开映射列表失败或未完成读取时也可能返回 0。清单中 `MemoryMapCollector.kt:192` 将 0 生成为 A。 | 缺失观测可能得到强结论。优先用桩区分完整可见、完整不可见、打开失败和读取中断。后两种应保留不可判定状态。尚无本轮真机误报证据。 |
| 2 · C7 进程位宽 | `elf_inspect.cpp:223` 区分 ELF32 和 ELF64。`CodeIntegrityCollector.kt:214,252` 固定读 8 字节并整体解码全局偏移表（GOT）槽。 | 对 32 位进程可能读入相邻槽，影响两条 A 级判断。用 32/64 位相邻非零槽夹具验证，并在真实 32 位进程复核。双架构构建成功不足以证明此项。 |
| 3 · C13 硬件证明 | `ScanOrchestrator.kt:142` 仅传机型。`AttestationVerifier.kt:144–180` 的锁状态、补丁声明默认空，机型能力表默认空。StrongBox 分支对未知机型使用 `!= true`。 | 前两条缺输入。取得可信 StrongBox 证明时，未知机型可能被判为能力矛盾。用已知支持、已知不支持、未知三组回放，分别验证缺失值。未确认发布包实际取得此类证明。 |
| 4 · C5 分级 | `AppFingerprintCollector.kt:128–184` 按内容匹配决定 B/C。库中标 C 但带内容词表的有 `app.lsposed_manager`、`app.dual_space`、`app.vmos`、`app.x8_sandbox`、`app.vphoneos`。 | 命中内容可产生 B。目录也写有内容命中给 B 的约定，需先明确库中等级是否为上限。逐项回放包名、内容命中、内容未命中，冻结分级契约后再改实现。 |
| 5 · C8 配置 | `BundledSignatureDb.kt:163` 与 `FRAMEWORK_INTERFACES.md` 使用 `ksu_prctl`，转换按原名传递。`BehaviorCollector.kt:36,67` 查找 `legacy_ksu_prctl`，随后用常量回退。 | 当前值相同，尚无由此导致的漏报证据。用两份不同的测试快照检查装配值，确保更新按预期生效。该项与 APatch 独立。 |
| 6 · SelfGuard 发布边界 | 本次公开 APK 为 Debug 签名构建，实际走 `ScanOrchestrator.kt:90–96` 的 Debug 分支。签名与 DEX 校验值的期望和实测同源。`SelfGuard.kt:56–100` 中签名比较经过 JNI。 | 两项缺少独立参照。不可据此宣称已验证重打包防护。生产构建需单独核验独立基准、合法升级及不匹配样本。 |

上述风险来自源码路径。A 级发现可单独使结论成立，故先核对 C6、C7 和 C13，未将推断记为发布版实测故障。

## 哪些部分值得测量

**P1 · C6/C9 共 7 行，先看映射读取和解析。** C6 在 `MemoryMapCollector.kt:15–40` 用 File 读 maps，按条件读 smaps。C9 在 `InstrumentProbeCollector.kt:30–49` 通过 `ProcSelfReads.kt:17–43` 优先走 JNI，失败后可走 JVM。两者都在 Kotlin 处理文本。先记录每轮读取次数、字节数、分配量及耗时，再比较各采集器内部复用一次快照的效果。保留 C6 先取模块列表的时序和独立对照，避免跨轮缓存。若解析仍是瓶颈，再评估局部 C++ 解析。

**P2 · C5 内容扫描和 C7 字节比对。** C5 的 18 条带内容词表，5 条先处理分级，其余 13 条进入性能候选。当前 `AppFingerprintCollector.kt:100–115` 分块读取 APK 原始字节并转为字符串。先分离文件读取、分配和匹配成本，再比较 Kotlin 内部优化和批量原生匹配。保留包查询、可更新特征及证据生成在原层。C7 的 1 条函数入口比对先测多次 JNI 往返成本，不改变 ELF 解析和原有地址验证语义。

**建议采用同一套实验判据。** 固定应用构建、规则、库版本、设备与环境。分开冷启动与稳态，按设备报告样本量、L2 总耗时与采集器耗时的 p50 / p95、内存分配、超时率。逐条比较原始发现、等级、覆盖状态、评分与结论。若收益未超过重复实验波动或出现语义差异，保留现状。探针变更仍须按仓库流程复核干净模拟器和两台基线真机。这里没有新的性能测量值。

**保持 Kotlin 的部分。** C10、C11、C12 大量使用框架回调、系统服务和权限状态。C9 网络判据也由 Kotlin 处理。没有证据表明把它们包装成 JNI 可以改善数据质量。规则、签名库、评分和报告维持可回放的实现。

## 如何复核逐项清单

1. **核对入口。** `app/src/main/kotlin/com/detectany/app/ScanOrchestrator.kt:33–45,125–143,165–169,248–263,277` 给出调度范围、特征注入与额外证据。原生实现位于 `core/native-platform/src/main/cpp/`。CSV 的第 11 列给出相对仓库根目录的完整路径，辅助定位按唯一文件名查找。
2. **对齐数据。** `data/signature/src/main/kotlin/com/detectany/data/signature/BundledSignatureDb.kt:76` 内嵌 JSON 的 paths、filesystems、properties、sockets、apps 各有 33、1、5、6、29 个固定 ID，共 74 个。3 个 supercall 配置和 2 份机型基线作为判断依据，不能重复加到 ID 数上。生产装配覆盖各模块的默认测试配置。
3. **对齐产出。** 另有 96 个内联 ID 或模板，包括成对属性、条件分支、硬件证明与自保护。已停用且采集入口未调用的 `behavior.supercall_timing` 不列入。目录里的 `frida.maps_strings`、`frida.thread_names`、`frida.dbus_port*` 对应 `frida.maps.*`、`frida.thread.*`、`frida.dbus.port*`，旧 RWX 项按现行 `frida.rwx.anon_clusters` 计一次。硬件证明按 C13 统计，C9 专指动态插桩。历史 README 的 145 项没有逐 ID 同口径清单，不能将差值解释成新增了 25 项。
4. **对齐判定。** `core/rules/src/main/kotlin/com/detectany/core/rules/RuleSet.kt:44–72,81–146` 中 31 条规则按最长前缀、同长框架优先、再按声明顺序选择。CSV 的规则列为单项静态归因，`behavior.selinux_label.*` 按三个标签依次列出。21 行无匹配规则，仍能以原始发现进入 `core/engine/src/main/kotlin/com/detectany/core/engine/ScoreModel.kt:56–106`。规则及评分不单计为检测项。
5. **识别历史分级差异。** 当前 `mount.too_clean` 在匹配机型时接线，`mount.stdev_deviation.*` 和六个 `prop.build_pair.*` 实际给 C。`mount.overlay.*` 分支可给 B、C 或无发现。CSV 记录实际可能输出的等级。历史目录仍可用于理解设计背景。

在仓库根目录用以下命令复核行数、列数及唯一性。查看对应标签的源码时用 `git show v0.5.0:相对路径`。

```bash
awk -F, 'NR==1 {next} NF!=13 || seen[$2]++ {bad=1} {a[$4]++; p[$10]++}
END {for (k in a) print k,a[k]; for (k in p) print k,p[k]; exit (bad || NR!=171)}' docs/NATIVE_AUDIT.csv
```

本次核验按固定标签重新提取五组库 ID、源码中的 `ruleId`、成对属性、证明异常与信息项，归一动态后缀后与 CSV 双向比对。检查结果仅覆盖该版本，以上 awk 命令只检查表格结构和计数。

## 附表 · Kotlin 规则归因核对

规则权重为 `RuleSet.kt` 的配置值，不能直接加到最终风险分。下表计入可归因的模板行数，包含条件分支。一个标签模板可能有多个不同归属，列合计不作为检测项总数。

**有一项归因冲突值得单测。** `rule.zygisknext` 与 `rule.rezygisk` 都声明了相同的 `path.rezygisk` 前缀，且都有框架名。按当前同长时的声明顺序，两条内置路径都会归入前者。后者没有其他前缀。这解释的是规则归属，原始发现仍保留。建议先明确预期归属，再加定向回放。此问题独立于 Native 迁移。

| 规则 | RuleSet.kt 行号 | 权重 | 可归因行数 |
|---|---:|---:|---:|
| `rule.magisk` | 85 | 12 | 10 |
| `rule.ksu` | 87 | 14 | 7 |
| `rule.ksunext` | 88 | 12 | 1 |
| `rule.sukisu` | 89 | 12 | 1 |
| `rule.apatch` | 91 | 14 | 5 |
| `rule.lsposed` | 93 | 12 | 9 |
| `rule.zygisknext` | 95 | 12 | 14 |
| `rule.rezygisk` | 96 | 12 | 0 |
| `rule.hook` | 98 | 15 | 9 |
| `rule.anti_detect` | 100 | 16 | 5 |
| `rule.su_binary` | 102 | 8 | 3 |
| `rule.repackaged` | 107 | 18 | 3 |
| `rule.attestation_info` | 110 | 6 | 3 |
| `rule.trickystore` | 113 | 18 | 7 |
| `rule.susfs` | 116 | 16 | 2 |
| `rule.trustmealready` | 119 | 12 | 1 |
| `rule.zygiskdetect` | 120 | 10 | 1 |
| `rule.vector` | 121 | 12 | 1 |
| `rule.neozygisk` | 122 | 12 | 1 |
| `rule.nyazygisk` | 123 | 12 | 1 |
| `rule.frida` | 126 | 16 | 10 |
| `rule.emulator` | 127 | 14 | 15 |
| `rule.virtual_env` | 128 | 14 | 3 |
| `rule.network_mitm` | 129 | 8 | 4 |
| `rule.sim_anomaly` | 132 | 8 | 4 |
| `rule.automation` | 133 | 12 | 7 |
| `rule.screenshare` | 134 | 14 | 12 |
| `rule.fakegps` | 137 | 10 | 1 |
| `rule.fakecamera` | 140 | 12 | 1 |
| `rule.deviceidchanger` | 143 | 10 | 2 |
| `rule.pif` | 146 | 12 | 8 |
