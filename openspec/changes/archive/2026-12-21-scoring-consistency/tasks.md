# Tasks

第 1–3 组为 2026-12-18 已完成的离线对照，所称“当前”指调整前的生产评分。第 4–5 组落实已确认的新口径，需使用新版独立验收。

## 1. 评分算术和归因

- [x] 1.1 SC-FR-001 在 `core/engine` 的主机测试加入固定输入、手算域分和定性断言。回放空集合、单 A/B/C、反检测乘数、截尾顺序和 49/50/100 分界，通过 `./gradlew :core:engine:test` 验证。
- [x] 1.2 SC-FR-001 在 `core/rules` 与引擎回放最长前缀、同长框架优先、规则只加一次及发现域和规则域不同的情况。运行 `./gradlew :core:rules:test :core:engine:test`，核对 app.ksunext 无重复加分，记录各域基础分与加分。

## 2. 定性差异回放（依赖 1）

- [x] 2.1 SC-FR-002 建立当前、五元组去重、跨域候选三列对照，覆盖重复 B、重复 SIM、同域与跨域 B/B 和 B/C、同采集器跨框架、同 ID 不同来源以及 C12 复合 B。逐例核对分数、定性及差异原因，保留引擎原始输入断言。
- [x] 2.2 SC-FR-002 对照三项电池、SIM 加两项电池、三类独立 C、节律 B 和未列入清单的证据。用测试验证子系统数，更新 `docs/DETECTION_CATALOG.md` 第十节的现状与策略差异，区分线上行为和候选结论。
- [x] 2.3 SC-NFR-001 在主机测试中正序、逆序和重复执行，核对结果集合一致，注入敏感标记并检查回放输出无泄露。确认测试之外无新增策略和 I/O。

## 3. 报告与验收（依赖 2）

- [x] 3.1 SC-FR-003 在 `feature/report` 对照同轮引擎、展示、导出和自保护输入。运行 `./gradlew :feature:report:test`，验证覆盖不足时保留风险且不生成趋势，空态和 v2 字段不漂移。
- [x] 3.2 SC-FR-003 在 `docs/REGRESSION.md` 对照 2026-12-18 三台真机四轮有效摘要，核对覆盖和基线结论分别记录，缺字段样本未冒充逐域复算。列出生产口径变更前需复测的受影响场景。
- [x] 3.3 SC-FR-001 至 SC-FR-003、SC-NFR-001 联合运行 `./gradlew --offline :core:rules:test :core:engine:test :feature:report:test` 和 `openspec validate scoring-consistency --strict`，记录结果和剩余政策差异，检查未改设备基线与产品行为。

## 4. 生产评分与回放迁移（依赖 1–3）

- [x] 4.1 SC-FR-002、SC-FR-004 在 `ScoreModel` 按本轮五元组去重计分。同步迁移重复 B、重复 SIM、同 ID 冲突和跨采集与自保护输入的测试。验证仅详情不同合并、框架缺省及空白等价、不同规则 ID 各计基础分、相同规则仅加分一次，内置规则下重复 app.magisk(B) 域权重 27、总分 10。保留带版本的旧版和仅去重两列历史期望。
- [x] 4.2 SC-FR-005 在真实评分路径实现单 A 或不同 ID 且不同域的双 B，取消同域双 B 和 B+C 定性。同步更新 `ScoreModelTest`、`DetectionEngineTest` 等相关断言，保留旧行为对照。验证 KSU、Magisk、C12、同采集器跨框架和框架与分类同名场景，核对 49/50 边界。
- [x] 4.3 SC-FR-006 将云手机条件改为三组指定 C 齐全。逐一验证三个可替换电池 ID、同类三项、两类三项、重复、前缀相似、错级、节律 B 与无电话硬件的边界。运行 `./gradlew :core:engine:test`，核对只改变定性条件，独立电池项仍分别加权。
- [x] 4.4 SC-FR-001、SC-FR-002、SC-NFR-001、SC-NFR-002 将 `ScorePolicyReplayTest` 第三列改为真实生产调用，移除测试中替代生产决策的计算。验证 15 组固定样本及新增边界的预期、排列、重复和并发隔离，检查无敏感输出、无额外采集。运行 `./gradlew --offline :core:rules:test :core:engine:test`。
- [x] 4.5 SC-FR-003、SC-FR-004、SC-NFR-002 对齐完整引擎、展示、v2 导出及自保护测试。核对 `ScoreReconciliationTest` 四条原始发现保留、magisk 域 42 变为 27、A 级定性保留，覆盖不足时无趋势。运行 `./gradlew :feature:report:test`，确认历史格式可读。
- [x] 4.6 SC-FR-004 至 SC-FR-006 更新 README、`docs/DETECTION_CATALOG.md`、`docs/CAPABILITY_BOUNDARIES.md` 与相关评分注释。逐行核对历史与新版回放数值、云手机 ID 清单、C12 实际归域和不再定性的组合，说明跨版本分差的解释限制。

## 5. 新版联合验收（依赖 4）

- [x] 5.1 SC-FR-001 至 SC-FR-006、SC-NFR-001 至 SC-NFR-002 运行 `./gradlew test :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug :app:verify16kAlignment` 与 `openspec validate scoring-consistency --strict`。记录结果、主包与测试包摘要、规则集和已知特征库版本。核对探针、权重、权限与设备基线未改。
- [x] 5.2 使用 5.1 的新版在干净模拟器执行设备测试与 L2 扫描，按仓库验证协议记录 API、分值、定性、发现和覆盖。核对原有模拟器信号，无新增 HOOK、ROOT、INSTRUMENTATION 误报，干净侧分数不升。对照 `docs/FP_CERTIFICATION.md` 列出已测和缺席的 API。
- [ ] 5.3 使用同版包按 `docs/FP_CERTIFICATION.md` 的干净真机矩阵逐台执行 `scripts/fp_certify.sh <serial>`，覆盖已建档的 Pixel 4、23124RN87C、2607DRA18C，记录合法状态及矩阵缺口。基线外发现、意外定性、超机型上限或无效报告均不得记为通过。缺席设备保留待验。
  - 2026-12-21 已通过 2/3 台（Pixel 4、`23124RN87C`）。`2607DRA18C` 本轮设备缺失，待补测。
- [x] 5.4 使用同版包在已建档 Pixel 8 上执行 `scripts/tp_certify.sh <serial>`，逐项核对原有五个必检 ID 及等级、分数至少 50、已定性及退出码 0。在 `docs/REGRESSION.md` 分列 5.2–5.4 每轮覆盖、受限原因、门槛与结果，区分发现缺失和仅定性改变。缺设备或无效样本不得沿用旧成绩。
