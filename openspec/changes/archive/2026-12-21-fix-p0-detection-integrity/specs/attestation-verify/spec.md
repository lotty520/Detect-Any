## MODIFIED Requirements

### Requirement: 证明字段交叉
P0-FR-003 校验 SHALL 将 RootOfTrust（verifiedBootState、deviceLocked）、补丁级别与 StrongBox 声明同系统声称值及机型能力基线交叉，矛盾时产出异常证据。

#### Scenario: StrongBox 声明越权
- **WHEN** 证明声称 StrongBox 而机型能力库明确标为不支持
- **THEN** 产出能力矛盾证据

#### Scenario: 声明缺失
- **WHEN** 机型能力未知或设备锁、补丁声明无效
- **THEN** 跳过缺少输入的对应检查

#### Scenario: 证明与系统声明冲突
- **WHEN** 硬件证明的锁状态为未锁定而系统声称已锁定，或证明补丁月份晚于系统声明
- **THEN** 从标准证明字段和设备声明识别对应矛盾
