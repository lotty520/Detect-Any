## MODIFIED Requirements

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

## ADDED Requirements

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
