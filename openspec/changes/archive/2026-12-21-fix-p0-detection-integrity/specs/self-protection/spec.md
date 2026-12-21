## MODIFIED Requirements

### Requirement: 自身完整性校验
P0-FR-006 应用 SHALL 在 native 层校验自身 APK 签名摘要与关键代码 CRC，预期值 MUST 由签名构建独立生成并分散编码存储；校验失败 MUST 产出 `repackaged` 类证据。

#### Scenario: 重打包被检出
- **WHEN** 应用被重签名重打包
- **THEN** 签名摘要与预期值不符并输出 repackaged 证据

#### Scenario: 代码更新
- **WHEN** 合法更新随构建刷新基准，或存在与基准不符的 DEX
- **THEN** 合法包通过，DEX 不符产生完整性异常

#### Scenario: 基准不可用
- **WHEN** 无可用构建基准
- **THEN** 标识未配置，禁止用实测值替代预期值
