# Detect-Any 能力边界声明

> 本文件为对外材料必读（change add-detect-any-app / specs 各能力「能力边界」条款）。
> 结论：检测是概率性的证据组合，不是单点绝对判定。

## 明确不承诺客户端检出的场景

| 场景 | 原因 | 兜底路径 |
|---|---|---|
| **KPM（内核补丁模块）存在性** | KPM 为纯内核态 ELF，加载/控制全部经 supercall（需 superkey），无用户态进程与驻留文件。公开文献不存在用户态 KPM 检测器 | C9 硬件证明（TrickyStore 类伪造会被证明链交叉捕获）；KPM 本体不做任何检出承诺 |
| **susfs 完整配置下的部分静态痕迹** | susfs 的 sus_path/sus_mount/sus_kstat 可对非 SU 进程隐藏挂载与统计字段 | 三路一致性残差（libc vs svc 的 stat/statfs 字段级发散 → `mount.fstype_cross`）、挂载数基线偏离（`mount.too_clean`）、证明交叉。验收按对抗组「组合风险分捕获 ≥85%」口径，非单信号 100% |
| **Play Integrity / 服务端图谱联合判定（L3 完整形态）** | 属 Phase 2 服务端（keybox 复用图谱、Integrity 解码通道） | 当前 C13 本地校验已可用：双根锚定与字段交叉离线成立；CRL 吊销检查需联网或 ≤7 天的本地快照，否则标注降级（不计分）；服务端装配后升级 |
| **redroid 类自托管容器农场（GitHub 活跃）** | LXC 容器跑完整 Android 系统：属性/构建指纹为真实形态，直通宿主外设时传感器节律也真实——与高端云手机同一客户端边界 | 指定 SIM 缺席 C、电池异常 C、传感器缺失 C 三个子系统齐全时才触发云手机例外；传感器节律 B 不可替代传感器缺失。真实外设直通仍需服务端。2026-11-12 GitHub 审计点名 |

## 检出的概率性本质

- 全部 B/C 级信号都会被针对（军备竞赛）；长期有效性锚定三类物理不变量：
  指令字节（prologue/GOT）、syscall 行为（三路 diff）、keybox 供应链（CRL/序列号）。
- B 级证据必须来自不同 rule ID 和不同证据域才可双 B 定性；C12 的 shell 建屏复合 B 与 ADB 姿态 C 共现时保留权重，不单独定性。
- 对外承诺锚定 **L3 组合检出率**，不承诺任何单点特征永久有效。
- rooted 合法用户与定制 ROM 正常用户是真实群体：默认分级响应（提示/降权/限功能），
  不做一刀切断；误处置率验收 <0.1%（干净样本集）。

## 扫描覆盖范围

L1 预期 C1、C3，L2 预期 C1 至 C12，L3 另含 C13。COMPLETE 只表示本档采集器全部返回 OK，不保证每个内部子探针都可用，也不能证明设备安全。LIMITED 表示部分能力受限，例如 C4 的系统门控。阻塞、缺项、重复或计划异常均为 INCOMPLETE。已有命中仍参与评分，未完成时请检查能力页并重试。自保护证据不补足采集范围。

## 环境相关边界

| 环境 | 边界 |
|---|---|
| Android 7（first_api_level < 26） | key attestation API 可用但硬件链不保证 → 只采集不采信，本地信号兜底（specs/attestation-verify「设备等级降级」） |
| Android 10+ / 现代 targetSdk | /proc/net/unix EACCES → C4 透明降级（ProbeCap 门控），不产生误报 |
| seccomp（Android 8+） | reboot 探针 fork 隔离执行；SIGSYS 死亡 = 不可判定而非证据 |
| 未装配真实 Google 双根 PEM | C13 验证走 Degraded（不采信），绝不误报 Spoof |
| 无网络 / Google 吊销端点不可达 | C13 的吊销检查退到本地快照（≤7 天）；无有效快照则该采集器标注降级（`crl=unavailable`）——链校验结论本身不变，不计分 |
| 吊销快照未签名 | `crl/status.json` 在 app 私有目录：root 可植入条目（让本机序列号「命中」）或删除（→ `crl=unavailable`）。前者只影响被 root 的设备自身；快照超 7 天、或系统时钟被回拨到保存时刻之前，一律不采用 |
| 特征热更新（可选通道） | 公钥未配置 = 仅内置基线；验签为 BouncyCastle Ed25519（不依赖平台 JCA）。更新索引不被信任（只用于导航：信封地址须与索引同协议 / 主机 / 端口，每份信封各自验签，单次最多补 32 份）。落盘的信封链对 root 可写：可删除（回退基线）或截短成更旧但签名有效的序列；纯增量链超过 4MB 读盘上限后整链被弃——运营须定期发全量信封 |
| C9 frida 控制端点探测 | 判据是「端口上是 frida 控制端点」：D-Bus 握手回 `REJECTED`（旧式传输），或回 HTTP 400 后 `/ws` 升级成功（frida-server 16.5.7–17.26.2）——不是 Frida 独占指纹，回环 27042 上一个按 RFC 应答的 `/ws` 端点也可以是刻意伪装的服务；2026-12-14 起才在设备上真正生效（此前无 INTERNET，回环 socket 建不了）。只认 `REJECTED` 的旧判据对真实 frida-server 全漏（2026-12-16 P8 实测），2026-12-16 起改两段式；设备侧验证见 DETECTION_ACCURACY |
| 系统信任库被植入第三方 CA | 吊销列表端点 TLS 钉 Google 自有根（GTS Root R1–R4）：握手失败 → 同上降级，不采用被中间人的列表。代价：Google 更换根密钥后需随版本更新 pin |
| 单个采集器卡死 | 引擎单采集器预算（默认 10s）：逾期即降级（不计分），其余采集器结果保留；逾期本身不是证据。超时后的换池推迟到在途扫描收尾，不打断并发扫描 |
| 应用自保护 | 已配置签名的单 APK 构建核对当前签名和根目录全部 DEX 的 ZIP CRC32 聚合值。未配置基准时跳过两项。CRC 不区分文件顺序，不能代替签名或抵御同时改写校验代码与基准。渠道重签、拆包需另行适配。 |

## 合规

- 应用枚举走 `<queries>` 声明式（不申报 QUERY_ALL_PACKAGES）。
- 联网面：L1/L2 扫描不访问外网（C9 的 D-Bus 握手探测只连本机回环，流量不出设备）；L3 仅访问 Google 的 keybox 吊销列表端点（TLS 钉 GTS 根，主机写死）；特征在线更新仅在发布方配置地址时每进程启动后访问一次；无遥测、无设备标识上行。
- 出端数据最小化：属性键仅哈希形态、值脱敏截断（`Redactor`）。
- 遥测默认关闭；FP 申诉样本经结构化导出（ReportExporter）人工回传。

## 虚拟显示器形态边界（2026-11-19）

- 合法虚拟屏（DeX/Chromecast/折叠副屏）分类白名单为空起步：未匹配形态一律 `unknown` C 级 weight-only，多厂商矩阵核验前不升 B（FP_CERTIFICATION 合法状态矩阵新增行跟踪）
- scrcpy 虚拟屏自带 FLAG_SECURE：shell 侧 `screencap -d` 不可用（取证需走 dumpsys / 采集器路径）
- socket A 级探针在 Enforcing API35 的 /proc/net/unix 门控不可达为既知边界（DETECTION_ACCURACY 已录）——虚拟显示器向量是该场景的兜底
