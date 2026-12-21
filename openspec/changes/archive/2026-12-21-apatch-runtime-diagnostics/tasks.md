# Tasks

## 1. 生效特征与 C8 装配

- [x] 1.1 APD-FR-001 在 `core/model` 和 `data/signature` 补齐成功值映射，保留旧数据格式。用 v19、两份不同合法快照、遗漏、重复、零、负数、溢出及无效十六进制输入验证设备侧局部跳过、其他族不受影响。
- [x] 1.2 APD-FR-001 保留 `tools/sigdb` 对显式畸形条目的拒绝，用本地测试验证未涉及该族的增量仍合法，原有合并与签名数据不变。将生效快照与同名增量的区别写入 `docs/FRAMEWORK_INTERFACES.md`。
- [x] 1.3 APD-FR-001 在 `BehaviorCollector` 和装配调用处消费同一快照，移除 APatch 比较与命令的固定回退。以注入返回值验证只有精确匹配才输出一次原 ID 和等级，缺配置零调用，现有 KSU 测试保持通过。

## 2. 原生返回值与轮次隔离

- [x] 2.1 APD-FR-002 修正 `core/native-platform` 的错误号来源，保持 JNI 返回结构。以可控返回值验证 -1、-4095、-4096、0、非匹配正值与成功值，核对错误号不会受 libc errno 污染。
- [x] 2.2 APD-FR-002、APD-NFR-001 按进程架构和调用前条件区分五种结果。验证 64 位设备的 32 位进程、未知架构、配置缺失、能力门控均不发起该调用，已执行错误不误归为未执行或未授权。更新 `docs/DETECTION_CATALOG.md`。
- [x] 2.3 APD-NFR-001 以每次采集独有的上下文替代共享 C8 元数据。使用并发、超时迟到、连续成功和异常输入验证无串轮、无额外调用、阻塞仍可见。运行 `./gradlew --offline :collectors:behavior-probe:testDebugUnitTest :data:signature:test :core:engine:test :core:rules:test`，对比相同证据的评分和定性。

## 3. 离线读者及设备测试记录

- [x] 3.1 APD-FR-004、APD-NFR-002 在 `scripts/tp_matrix.py` 增加严格的 schema 2 读取及环境分组。用 `python3 -B scripts/test_tp_matrix.py` 验证历史两轮统计不变、缺通道证明待验、显式不支持和未执行无效、专用对照 1/2 独立计数、乱序去重及冲突拒绝。更新 `docs/FP_CERTIFICATION.md` 的读表口径。
- [x] 3.2 APD-FR-003、APD-NFR-002 在 `ReportUiSmokeTest` 按请求输出同轮白名单诊断行，保留原报告。为干净环境和专用阳性对照区分断言，保留原零误报检查。用构造报告验证无请求时零新增日志、状态与发现一致、错误及敏感标记不泄露至输出和产品导出。
- [x] 3.3 APD-FR-003、APD-FR-004、APD-NFR-002 接入 `--record-diagnostics FILE` 和同轮解析。用模拟 adb 验证单次有效扫描、完整及 C4 受限、旧行、缺行、重复、截断、错误架构、矛盾、超时与测试失败。验证原 `--record` 格式、退出 0/1/2/3 和 FP 入口不变，运行 `/bin/bash scripts/test_certify_scan.sh` 与矩阵套件，补充并实跑文档命令。

## 4. 集成与设备验收

- [x] 4.1 APD-FR-001 至 APD-FR-004、APD-NFR-001/002 运行 `./gradlew test :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :app:verify16kAlignment`、`openspec validate apatch-runtime-diagnostics --strict` 和 `git diff --check`。核对测试结果、双 ABI 构建、对齐、原有基线和产品导出兼容性。
- [x] 4.2 APD-FR-002 至 APD-FR-004 在保持原权限的 Pixel 8 上运行两轮 `scripts/tp_certify.sh` 诊断模式，要求两轮均通过既有 TP 门槛，逐轮核对独立运行事实、进程架构、诊断、C8 发现与离线重放。在已有授权的专用环境可用时另做正向对照，缺席就记录未验证，禁止用构造结果填补。证据写入 `docs/REGRESSION.md`。
- [x] 4.3 APD-NFR-001/002 使用与 4.2 同版的主包及测试包，在干净 Redmi 13C 5G（`23124RN87C`）运行 `scripts/fp_certify.sh` 并确认退出 0。另在干净模拟器验证正常启动 L2 及设备测试，核对新误报为零、评分不升。记录构建、覆盖、评分、发现差异和退出码。两台基线真机和模拟器验证通过后才可提交，保留原机型档案。
