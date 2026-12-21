# signal-collection Specification

## Purpose

提供 C1-C8 框架无关的纯取证采集器：路径/挂载/属性/网络端点/应用指纹/内存映射/指令完整性/接口行为，为检测引擎与规则提供统一观测来源。

## Requirements

### Requirement: 采集器框架无关
采集器 SHALL 只输出取证观测（原始事实），MUST NOT 内嵌任何具体框架的判定逻辑或特征常量；新增框架目标 MUST NOT 导致新增采集器。新增：内存编辑器、脚本自动化工具、虚拟机应用、模拟器构建属性模式全部走特征数据热更新，不新增采集器。

#### Scenario: 新框架仅改数据
- **WHEN** 特征数据更新引入一个此前未覆盖的框架
- **THEN** 仅规则与特征数据变化，采集器代码保持不变

#### Scenario: 新作弊工具仅改数据
- **WHEN** 特征数据更新引入 GameGuardian / Lucky Patcher / VMOS / 模拟器等新条目
- **THEN** 仅特征数据与规则变化，采集器代码保持不变
### Requirement: 三路执行观测
文件与系统调用类观测 MUST 可经三层路径（Java API、libc 包装、裸 svc）分别执行，并输出各层原始结果供规则比对。

#### Scenario: 层间不一致被记录
- **WHEN** 某一层的系统调用被 hook 并返回伪造结果
- **THEN** 三层结果不一致作为独立观测被记录

### Requirement: supercall 行为探测
接口行为采集 SHALL 提供 KernelSU 系的 reboot 双魔数探测（fd 表新增 anon_inode 设备 fd 与后续 ioctl，未授权命令返回 -EPERM 可区分）与 APatch 的独立 supercall 布局探测；全部魔数与命令号 MUST 来自特征数据，MUST NOT 编译期写死。

#### Scenario: KSU 系内核探测
- **WHEN** 设备内核为 KernelSU 主线/Next/SukiSU 任一当前版本
- **THEN** 探测取得可区分的 fd 表变化或权限错误码观测

#### Scenario: 原厂内核不误报
- **WHEN** 设备为未修改的原厂内核
- **THEN** 探测退化为普通调用失败且不产生命中

### Requirement: 结构性内存观测
内存映射采集 SHALL 覆盖 maps/fd readlink/smaps 脏页/soinfo 链表/class loader 计数与可执行自探针，输出结构类观测而非仅字符串匹配。

#### Scenario: 注入后结构计数异常
- **WHEN** 本进程被注入额外 class loader
- **THEN** class loader 计数观测高于该应用基线并被记录

#### Scenario: maps 读取被篡改
- **WHEN** maps 读取被 hook 抹除痕迹
- **THEN** 可执行自探针（自建可执行映射的可见性校验）产出异常观测

### Requirement: 自身指令完整性
指令完整性采集 SHALL 将自身敏感函数 prologue 与磁盘 ELF 比对、校验 GOT/PLT 完整性，校验清单 MUST 覆盖全部采集器自身入口。

#### Scenario: 采集入口被 hook
- **WHEN** 采集器函数入口被 inline hook 改写
- **THEN** 内存与磁盘字节比对产出不一致观测

### Requirement: 兼容门控强制
全部采集器 MUST 经统一能力查询接口（版本 × 内核 × targetSdk → 允许/降级/阻塞）决定执行路径，MUST NOT 使用「先试探再回退」的裸 syscall 模式。

#### Scenario: 危险 syscall 被禁止
- **WHEN** 运行环境为 Android 9-11 且目标 syscall 不在 seccomp 白名单
- **THEN** 该 syscall 不被发起，采集走门控指定的替代路径

### Requirement: 采集隐私最小化
采集输出 MUST 仅包含检测所需观测；任何出端（导出/遥测）数据 MUST 经过哈希脱敏且仅含特征数据声明允许的字段。

#### Scenario: 属性快照脱敏
- **WHEN** 属性观测进入导出或遥测通道
- **THEN** 仅特征数据声明键的哈希化结果出现，无全量明文

### Requirement: 应用指纹覆盖作弊工具
P0-FR-004 静态证据 MUST 同时受匹配强度和条目等级限制，最高为 B，仅包名匹配最高为 C。C5 应用指纹采集 SHALL 通过特征数据覆盖以下作弊工具类别：
- 内存编辑器（GameGuardian guardian.aurora、Cheat Engine ceserver、八门神器、烧饼修改器、葫芦侠）
- 脚本自动化（AutoX.js、EasyClick、按键精灵、触动精灵、MacroDroid）
- 虚拟机/沙箱（VMOS、光速虚拟机、X8 Sandbox、Parallel Space、VirtualXposed）
- IAP 破解（Lucky Patcher）
- SSL 绕过（JustTrustMe、Zygisk-SSL-Unpinning）

#### Scenario: GameGuardian detected via package
- **WHEN** guardian.aurora is installed and matches a B-grade content rule
- **THEN** C5 produces B-grade memory editor finding

#### Scenario: VMOS detected via package
- **WHEN** com.vmos.* is installed and matches a C-grade rule, with or without matching content
- **THEN** C5 produces C-grade virtual environment finding

### Requirement: 模拟器构建属性模式
特征数据 SHALL 包含模拟器构建属性匹配模式（Build.FINGERPRINT/MODEL/PRODUCT/HARDWARE/BRAND 的已知模拟器字符串），供 C10 虚拟环境采集器消费（C2 为挂载采集器——2026-11-10 编号纠正）。

#### Scenario: 模拟器特征模式可热更新
- **WHEN** 新模拟器发布并添加到特征数据
- **THEN** 无需代码变更即可检测

### Requirement: APD-FR-001 生效配置一致性

C8 MUST 从同一份生效特征快照取得 APatch 命令、调用参数及预期成功值。只有配置唯一、有效且返回值与预期成功值精确相等时，才 SHALL 输出一条 `behavior.apatch_supercall(B)`。无效或缺失配置 MUST NOT 使用硬编码常量补齐，不得影响其余可用子探针。

#### Scenario: 成功值随快照变化
- **WHEN** 两个合法快照具有不同成功值，同一个构造返回值仅与第一份相等
- **THEN** 仅第一份产出一条对应 B 级发现，第二份记录无匹配，切换快照不回写旧轮次

#### Scenario: 不完整或冲突的配置
- **WHEN** APatch 条目缺失、重复，必需字段缺失，或命令及成功值含非法字符、为零、越界或可被解释为负错误码
- **THEN** 该子探针不执行，报告配置不可用，其他子探针继续，扫描不抛异常，不产生 APatch 行为发现

### Requirement: APD-FR-002 每轮结果和原生错误

C8 MUST 依据实际运行架构、是否发起调用和返回值区分匹配、调用完成但无匹配、架构不支持和明确未执行。缺失可靠证据时 MUST 标为未知。原生错误 MUST 从本次裸调用的返回值推导，不能用线程遗留错误码或耗时判定成功。普通失败 MUST NOT 推断授权、框架是否运行或设备是否干净。

#### Scenario: 原生返回错误
- **WHEN** 支持的架构已执行，分别返回 -1、-4095、-4096、0 或非预期正值
- **THEN** 五次均为无匹配，仅前两次有可解释的错误号 1 和 4095，其他三次不附错误号，均无行为发现

#### Scenario: 不支持与未执行
- **WHEN** 64 位设备运行不支持的 32 位进程，或支持的进程在调用前因配置校验未通过而跳过
- **THEN** 前者记录架构不支持，后者记录明确未执行并标明配置原因，两者均不得发起该原生调用

#### Scenario: 已知成功与未知结果
- **WHEN** 一轮收到精确成功值，随后一轮超时、阻塞或缺失可信结果
- **THEN** 首轮记录匹配，后轮记录未知，不推定调用未发生，不复制首轮结果，保留既有覆盖和核准限制

### Requirement: APD-NFR-001 扫描隔离和行为兼容

诊断 MUST 只消费本轮既有观测，不增加探测次数、重试、等待、网络访问或授权操作。并发采集 MUST 隔离各轮元数据。新增诊断 MUST NOT 独立参与评分、改变规则归因或掩盖阻塞、异常与超时。相同有效配置和观测下原有发现、等级、评分、定性及覆盖语义 MUST 保持一致。

#### Scenario: 并发与迟到结果
- **WHEN** 两次并发扫描分别产生匹配和错误，另有前轮超时任务迟到
- **THEN** 每轮的发现、错误和诊断仅对应本轮输入，迟到任务不能修改已交付的报告

#### Scenario: 管理器命中且行为未匹配
- **WHEN** 仅管理器指纹命中且行为调用失败
- **THEN** 保留管理器发现，无新增计分项，诊断开关不改变总分或定性，原调用次数不增加

### Requirement: P0-FR-001 映射可见性
C6 MUST 只在完整、非空且未找到目标的映射列表上产生不可见证据。

#### Scenario: 缺少完整观测
- **WHEN** 打开失败、读取出错、格式异常或空列表
- **THEN** 返回不可判定，不据此报告篡改或隐藏映射

### Requirement: P0-FR-002 进程指针宽度
C7 MUST 按进程位宽读取并解码单个 GOT 槽，短读无效。APK 内的磁盘参照 MUST 按实际加载的 ABI 精确选取。

#### Scenario: 多 ABI 安装包
- **WHEN** 32 位进程加载双 ABI APK，64 位库排在前面
- **THEN** C7 仍用 32 位库验证，缺少对应条目时不得回退到其他架构

#### Scenario: 非零相邻槽
- **WHEN** 在 32 或 64 位进程读取相邻指针
- **THEN** 分别只取目标的 4 或 8 字节

### Requirement: P0-FR-005 配置生效
C8 MUST 从当前快照读取 ksu_prctl，不得用固定值替代。选项必须为最高位置位的 32 位无符号魔数，避免普通正数控制命令和位宽截断。

#### Scenario: 更新与无效配置
- **WHEN** 选项更新、缺失、重复或非法
- **THEN** 有效更新随快照生效，其他情况跳过该项

### Requirement: P0-NFR-001 兼容与核验
扫描 MUST 保持接口、权限、双 ABI 和 16 KB 对齐，探针变更提交前必须验证设备基线。

#### Scenario: 干净环境
- **WHEN** 运行 L2 扫描
- **THEN** 不产生新增误报，Pixel 8 的既有真阳性仍可复现
