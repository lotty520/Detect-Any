# P0 修复验证记录

2026-12-21，基于 `62debd0` 的工作区，未发布。原始问题及行号以 `docs/NATIVE_AUDIT.md` 的 v0.5.0 快照为准。

| 需求 | 实现与验证 | 结果 |
|---|---|---|
| P0-FR-001 | `maps_visibility.h`、`MemoryMapCollector`。独立原生测试和 `MemoryMapAnalyzerTest` | 空、打开失败、读错、畸形和截断不判 A。完整命中和缺失分开。空快照无隐藏映射误报 |
| P0-FR-002 | `IntegrityAnalyzer.readSlot`、`CodeIntegrityCollector.referenceEntry`、`IntegrityAnalyzerTest`、`ReferenceStampTest`、`CodeIntegrityMutationTest` | 相邻非零槽、短读、过长读、缺失架构和多 ABI 回放通过。Redmi 真实 32 位及 64 位均验证 C7 正常执行 |
| P0-FR-003 | `KeyDescriptionParser`、`AttestationVerifier`、`ScanOrchestrator`。主机证书向量和 `AttestationDeviceSmokeTest` | 未知 / 支持 / 明确不支持、非法日期和锁状态回放通过。Pixel 8 实际签发链解析通过。此项验证字段读取，不保证设备能通过根锚定 |
| P0-FR-004 | `AppFingerprintMatcherTest` 和 `ScanPlanTest` | 5 条 C 级配置分别回放纯包名、内容命中和未命中，15 种组合均为 C |
| P0-FR-005 | `SignatureStoreTest` 和 `BehaviorLogicTest` | 两份快照装配值不同，缺失、重复、截断风险和非法值不回退。未向真机下发实验配置 |
| P0-FR-006 | `generateDebugGuardBaseline`、`generateReleaseGuardBaseline`、`SelfGuardTest` 和 `SelfGuardSmokeTest` | 独立使用 apksigner 读证书并解压重算各 DEX 的 CRC，Debug 19 个和 R8 Release 1 个均一致，替换输入后的负例均不匹配 |

## 复核命令

```sh
c++ -std=c++17 -Wall -Wextra -Werror core/native-platform/src/test/cpp/maps_visibility_test.cpp -o /tmp/da-p0-maps && /tmp/da-p0-maps
./gradlew --offline test :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :app:verify16kAlignment
openspec validate fix-p0-detection-integrity --strict
```

## 选库修复前的设备和产物

- 同版 Debug 主包 SHA-256 为 `bf5c8bd6ed6fd67e32f95d81e9d3dd11814a42a16cf8fdc3712b4cb5d65c1b84`，测试包为 `cab14fd1c4f1c0eb0b687e6af06d65748093a2a6855b64ea7487ced77c9fc82e`。
- Pixel 8 运行 `scripts/tp_certify.sh`，84 分、10 条、5/5 必命中，C4 平台受限。证明与自保护专项 7/7 通过。
- API 35 干净模拟器首轮 10253 ms 未完成，排除。重跑 5273 ms，78 分、9 条，11 个采集器正常，C4 受限，0 未完成。整套 instrumentation 29 通过、0 失败，APatch 专用阳性和 scrcpy 实时显示两项因前置环境不满足跳过。
- 用本机测试证书构建启用 R8 的 Release，覆盖安装到同签名 Debug 之上，80 分、10 条。相较 Debug 多出 C10 的 `sensor_constant`，无重打包告警。两个变体均未使用正式分发证书。
- 相同 Release APK 改用一次性证书重签，在本次只读模拟器内安装，96 分、11 条，相比原包新增且仅新增 `selfguard.repackaged_signature`（A）。已清理临时负样本、密钥并关闭该模拟器。
- 全模块主机测试 XML 合计 459 次执行（含不同构建变体），无失败、错误或跳过。Lint 0 错误、37 警告。Debug、测试包和测试签名 Release 均通过 16 KB 门禁。原生主机测试、OpenSpec 严格校验与 `git diff --check` 均通过。

## 选库修复后的设备和产物

- 新包哈希与 Redmi 回归步骤见 `docs/REGRESSION.md` 的「P0 修复后的双架构核验」。初次 32 位扫描 C7 降级，改用 `ProbeJni.compiledAbi()` 精确选择库后，两种位宽实测均为 C7 OK、36 分、8 条，默认架构误报核准通过。设备已恢复默认安装。
- 全模块主机测试 461 次执行，失败、错误、跳过均为 0。Debug 主包和测试包已重新构建，16 KB 门禁通过。Lint 0 错误、37 警告。
- 同版干净模拟器 L2 界面 78 分、9 条，测试进程 92 分、10 条，C7 正常且无新增误报。32 项设备测试中 30 通过、0 失败、2 项前置条件不满足跳过。
- 测试签名 R8 Release 重新构建成功，SHA-256 为 `7e204a1f6c116213afd21859c11064dc2926316a90e41e12f45194f31e933c2a`。16 KB 对齐通过，独立核对 Debug 的 19 个 DEX 和 Release 的 1 个 DEX，证书与聚合校验值均与基准一致。实际重签安装对照使用选库修复前的版本。

- Pixel 8（API 36）已用上述同版 Debug 主包和测试包复核。L2 真阳性核准通过，84 分、10 条、必检 5/5，仅 C4 平台受限。C7 状态正常，实际为 ELF64 和 8 字节 GOT 槽。C7、真实证明链解析及自保护专项共 8 项通过。

## 发布验证边界

- 正式证书构建及分发环境未验证。本次没有签发正式版本。
