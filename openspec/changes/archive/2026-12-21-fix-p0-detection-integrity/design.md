## Context

以 docs/NATIVE_AUDIT.md 六组风险为范围。原规范把 VMOS 一律判为 B，与库中 C 冲突。本次明确静态证据上限，保留原版审计快照。

## Goals / Non-Goals

降低不完整证据的误判，恢复真实输入链路。无需新探针、ABI、签名库条目或热更新协议，不发布。

## Decisions

1. C6 按完整观测、缺失、不可判定分流。C7 按本进程指针宽度解码。2026-12-21 Redmi 32 位复核发现 APK 首个同名条目为 arm64，符号验证失败导致 C7 降级。先用已加载库的 compiledAbi 选取对应 ZIP 条目，再按既有尺寸和 CRC 校验缓存。
2. C13 以 Android KeyDescription 标准字段为准，声明取当前设备锁属性和补丁日期，未知能力不推测。依据 https://source.android.com/docs/security/features/keystore/attestation （2026-12-21）。
3. C5 取配置上限与匹配强度的较弱者。C8 每个配置快照只使用唯一有效选项。
4. 已签名变体在打包前根据证书与全部 DEX 生成基准，原生层和生成资源分开存储。校验按各 DEX CRC32 排序聚合以兼容打包重命名。未配置签名的产物不得当成已验证版本。

## Risks / Trade-offs

CRC 与本地分散存储只用于一致性检查，无法抵御同时替换代码和基准。多 DEX 的顺序变化不会改变聚合结果。构建工具变更需核对最终包。异常输入不得产生新的强证据。回退以整组源码与同版构建产物为单位，无数据迁移。
