# Proposal

## Why

Pixel 8 上两轮 L2 均为 84 分、单机必检 5/5，独立证据 E-003 确认 APatch 守护进程运行，但两份报告都没有 C8 的 APatch 发现。维护者需要区分调用已完成但无匹配、架构不支持、确定未执行和结果未知，避免把权限假设当成设备事实。

## What Changes

- 让 C8 从同一份生效特征快照读取 APatch 命令与成功返回值。按原生调用实际返回值记录错误，隔离并发和超时轮次。
- 在设备测试报告旁输出同轮、脱敏的诊断摘要，离线复核其与 C8 状态、发现和进程架构的一致性。旧报告保留原判，缺诊断标为未知。
- 分开验证干净环境、普通应用环境及已有授权的专用对照环境。只在独立证据齐全时评价运行态检出，单机门槛及原有真阳性矩阵分母规则保持不变。
- 不新增检测信号，不改变评分、等级、权限、产品导出、签名库内容或热更新合并策略。不获取设备密钥，不自动部署或启用目标框架，不启用计时判定。

## Capabilities

### New Capabilities

无。

### Modified Capabilities

- `signal-collection` 增加 APatch 子探针的配置、结果分类、原生错误和轮次隔离要求。
- `evidence-report` 增加设备测试专用的诊断记录及其离线验证要求，兼容既有核准报告和历史样本。

## Impact

涉及 `core/model`、`data/signature`、`core/native-platform`、`collectors/behavior-probe`、`app` 的装配与设备测试、核准脚本及回归文档。沿用现有采集器接口和主机工具。与 `scan-completeness`、`tp-validation-matrix` 的在途契约并行，保持原有报告和样本可读。探针相关实现提交前需要干净模拟器验证、Redmi 13C 5G 误报核准和 Pixel 8 真阳性核准。
