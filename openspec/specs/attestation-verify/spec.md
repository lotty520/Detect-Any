# attestation-verify Specification

## Purpose

硬件证明能力：发起带随机 nonce 的 key attestation、离线解析证书链并按 Google 双根与官方 CRL 校验，按设备首发 API 等级分级降级，为 L3 档提供硬件信任锚。

## Requirements

### Requirement: 证明发起与取链
应用 SHALL 以本地生成的随机 nonce 发起硬件密钥 attestation，并获取完整证书链用于校验。

#### Scenario: 支持设备取链
- **WHEN** 设备密钥库支持 attestation
- **THEN** 返回携带 nonce 回显的完整证书链

### Requirement: 根锚定与硬件判定
证书链校验 MUST 只信任 Google attestation 双根（旧 RSA 根与 2026-02 起新启用的 ECDSA 根并存）；链根不匹配或安全级别为软件实现的结果 MUST 判为「无硬件证明」，MUST NOT 作为信任依据。

#### Scenario: 软件 attestation 不被采信
- **WHEN** 证书链由软件 attestation 密钥（AOSP 公开密钥）签出
- **THEN** 结果标注为无硬件证明，仅作采集信号

### Requirement: 链校验规则
校验 MUST 只采信链上第一个出现的 attestation 扩展；MUST 对链上每张证书执行 CRL 吊销检查；attestationApplicationId MUST 与应用自身包名和签名摘要绑定。

#### Scenario: 追加伪造叶子被拒
- **WHEN** 攻击者在合法链尾追加自签叶子证书
- **THEN** 追加的 attestation 扩展不被采信

#### Scenario: 应用绑定不匹配
- **WHEN** 证书扩展中的应用标识与本应用不符（中继）
- **THEN** 校验失败并产出异常证据

### Requirement: CRL 消费与离线快照
应用 SHALL 按官方端点拉取 keybox 吊销状态（遵循缓存控制节流）并维护离线快照；命中吊销序列号 MUST 产出 `attestation_spoof` 类证据。
拉取端点 MUST 经证书锁定（仅接受 Google 自有根签发的链），且主机 MUST 限定为 `android.googleapis.com`（证书锁定只覆盖该主机，其它主机的端点 MUST 拒绝而非静默退回仅系统信任）；离线 SHALL 使用持久化快照（超龄即弃）；吊销检查未能执行时 MUST 标注降级，MUST NOT 表现为「已核未命中」（2026-12-14 审计修复）。
缓存与快照的新鲜度以保存时刻计；系统时钟被回拨（年龄为负）时新鲜度无从判断，MUST 按过期处理（2026-12-15 审计返修）。
吊销列表的拉取 SHALL 在后台进行且 MUST NOT 使硬件证明结论超时：扫描路径上只做有界等待，等不到即按「吊销检查未能执行」继续给出链校验结论。

#### Scenario: 吊销序列号命中
- **WHEN** 证书链中的序列号存在于 CRL
- **THEN** 输出 attestation_spoof 证据并推高风险分

#### Scenario: 吊销检查未能执行
- **WHEN** 端点不可达且无有效快照（或快照已超龄）
- **THEN** 证明采集器标注降级（`crl=unavailable`），不产出计分证据，链校验结论本身不变

#### Scenario: 端点连接挂起
- **WHEN** 吊销端点在证明过程中无响应
- **THEN** 有界等待结束后证明照常给出链校验结论（吊销检查按未能执行标注），证明不因吊销列表而超时

#### Scenario: 系统信任库被植入第三方 CA
- **WHEN** 吊销端点的证书链由非 Google 自有根签发
- **THEN** 握手失败并按「吊销检查未能执行」降级，不采用该链下发的列表

#### Scenario: 端点主机不在证书锁定范围内
- **WHEN** 吊销端点 URL 的主机不是 `android.googleapis.com`（或降级为 http）
- **THEN** 在发起任何网络请求之前拒绝，按「吊销检查未能执行」降级

#### Scenario: 系统时钟被回拨
- **WHEN** 设备时钟被回拨到快照保存时刻（或上次成功拉取时刻）之前
- **THEN** 缓存与快照的新鲜度无从判断：缓存重新拉取；快照按「吊销检查未能执行」标注降级，而不是因年龄为负被当作仍在保质期内

### Requirement: 设备等级降级
当设备 `ro.product.first_api_level` 低于 26 或链根不满足硬件锚定时，证明结果 MUST 只采集不采信并标注降级，由 L2 本地信号兜底。

#### Scenario: Android 7 设备降级
- **WHEN** 在 7.x 且首发 API 低于 26 的设备上发起证明
- **THEN** 结果标注降级，最终判定不依赖该证明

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
