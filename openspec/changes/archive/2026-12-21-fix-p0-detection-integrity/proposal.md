## Why

v0.5.0 的原生能力审计发现六处证据、配置和构建基准不一致，可能造成误判或使检查无效。用户扫描时需要区分观测失败与可信矛盾。

## What Changes

逐项修复 C6、C7、C13、C5、C8 和 SelfGuard，补充回放及设备核验。保持扫描接口、数据库版本及评分公式。

## Capabilities

### Modified Capabilities

- `signal-collection` — P0-FR-001、002、004、005 的输入和分级
- `attestation-verify` — P0-FR-003 证明解析与声明
- `self-protection` — P0-FR-006 签名和 DEX 校验

## Impact

涉及 native-platform、四组采集器、证明、配置转换、应用装配、自保护与构建。无新增权限或远程调用。
