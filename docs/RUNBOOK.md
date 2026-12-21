# Detect-Any 使用与运维手册

## 导出报告版本

新读取器先按版本分支。旧格式可能省略默认版本号，缺少覆盖摘要时一律按未知处理，不参与对比或核准。严格拒绝额外字段的旧读取器需要升级。v2 保留原分数、发现、脱敏及 `degradedCollectors`（实际返回的非 OK 项）语义。下面是同一档位的新旧字段节选。

```json
{"schemaVersion":1,"tier":"L1","degradedCollectors":["C3_PROPERTY"]}
```

```json
{"schemaVersion":2,"tier":"L1","degradedCollectors":["C3_PROPERTY"],"coverage":{"state":"INCOMPLETE","planValid":true,"collectors":[{"id":"C1_PATH","status":"OK","reason":"NONE"},{"id":"C3_PROPERTY","status":"BLOCKED","reason":"TIMEOUT"}]}}
```

`planValid` 表示计划非空且没有额外项目，逐项缺失、无效或阻塞仍会导致 INCOMPLETE。覆盖摘要仅输出固定标识、状态及原因码，不输出采集元数据。

## 构建

```bash
./gradlew assembleDebug      # 调试构建（21 模块 + 双 ABI native）
./gradlew assembleRelease    # 发布构建（见「发布装配清单」）
```

要求：JDK 17+、Android SDK（platforms 35、NDK 25.2.9519653、CMake 3.22.1）、Gradle 8.9（wrapper 自带）。

## 测试（本手册内命令均已验证可运行）

```bash
./gradlew test                              # 全部主机单测（compat/采集器分析器/引擎/证明/自保护/报告）
./gradlew :app:connectedDebugAndroidTest    # 设备/模拟器冒烟 + UI 走查 + 时延探针
```

> `test` 不要带冒号：不带冒号时 Gradle 执行**所有模块**的同名任务（含 Android 库的 debug / release
> 变体），2026-12-15 实测 336 例全过；带冒号的 `:test` 只匹配根项目，而根项目没有该任务，直接报
> `task 'test' not found in root project`。此前记录的「根任务 `test` 是空操作」不准确。

注意：`connectedAndroidTest` **不支持** `--tests` 过滤器，请全量执行。

## 产物核验（16KB 对齐 / 无系统 crypto 依赖）

**首选：自动门禁**（packageDebug/packageRelease/packageDebugAndroidTest 后强制执行，
同时校验 APK zip 对齐与全部打包 so 的 PT_LOAD p_align≥16384）：

```bash
./gradlew :app:verify16kAlignment
```

> 2026-11-06：该门禁曾拦截 conscrypt-android 2.5.2（libconscrypt_jni.so p_align=4096，
> 无 16KB 版本、Play 已强制）——已移除该依赖，Android 7 TLS 1.3 改走 GMS
> Conscrypt Provider（GmsCore_OpenSSL），缺失时回落 TLS 1.2 + 自有锚/pinning。
> 新增 native 依赖必须过此门禁。

```bash
SO=$(find core/native-platform/build -name "libdetectany_native.so" -path "*stripped*arm64*" | head -1)
RE=$(ls ~/Library/Android/sdk/ndk/*/toolchains/llvm/prebuilt/*/bin/llvm-readelf | head -1)
$RE -lW "$SO" | grep LOAD     # Align 必须为 0x4000
$RE -dW "$SO" | grep NEEDED   # 仅允许 liblog/libm/libdl/libc
```

## 特征热更新运营

- 数据格式：`data/signature/src/main/kotlin/.../SignatureDb.kt`（JSON schema）。
- 更新信封：`SignedUpdate`（ed25519 签名，payload ≤200KB）。
- **信封约定（2026-12-14）**：外层 `version` MUST 等于 `payload.version`。签名只覆盖 payload，
  外层字段不在签名字节内——不绑定的话，把外层 `version` 改大即可把 store 钉在高版本，
  之后一切合法更新都被「版本回退」检查拒绝。`SignatureStore.apply` 对不相等的信封一律拒绝
  （`envelope version … not covered by signature`）。
- 发布流程：改动条目 → 递增 `version`（payload 内同步）→ 运营密钥签名 → 发布到 GitHub Release 资产
  （工具与步骤见本节末「发布流程：GitHub Release 资产」）。
- **验签实现**：BouncyCastle 轻量 API，**不走 JCA 算法名查找**。Android 平台的 Conscrypt 没有 Ed25519，
  `KeyFactory.getInstance("Ed25519")` 在设备上必然抛 `NoSuchAlgorithmException`——2026-12-15 审计返修：
  此前的 JCA 实现让更新通道在设备上从未可用，而主机测试全绿（桌面 JDK 自带 Ed25519）。
  设备实证：`SignatureVerifierDeviceTest`。
- **装配（2026-12-14 接线）**：经 Gradle 属性注入，缺省为空 = 仅内置基线、与接线前行为一致。
  - `DA_SIGNATURE_PUBKEY_B64`：ed25519 公钥（X.509 SubjectPublicKeyInfo 的 base64）。两种拒绝要分清：
    - `update channel not configured`：构建时未配置公钥。
    - `update channel unavailable: DA_SIGNATURE_PUBKEY_B64 is set but is not a valid Ed25519 public key`：
      配了但不可用（坏 base64 / 不是 Ed25519 的 X.509 公钥）；logcat tag `SIG` 有 `configured signature key is unusable`。
  - `DA_SIGNATURE_UPDATE_URL`：更新地址（HTTPS）。非空时每个进程启动后后台刷新一次（编排器是
    Application 级单例），失败保持当前特征库、下次启动再试。**这会让 app 在启动时联网**——见下节
    「联网面与权限」。地址可以是两种形态：
    - **单份信封**：地址直接返回该信封的 JSON（旧行为，继续支持）。设备错过中间几版时，最新增量会因
      基线不匹配被拒，只能靠发全量兜底。
    - **索引（推荐）**：JSON 数组，按版本列出各信封的地址。设备只拉取高于自身版本的信封，逐份验签、
      按序装载——新装机 / 长期离线的设备由此补齐（2026-12-15）：

      ```json
      [
        {"version": 18, "url": "https://<host>/db/v18.json"},
        {"version": 19, "url": "https://<host>/db/v19.json"}
      ]
      ```

      索引**不需要签名，也不被信任**：它只决定去哪里取信封，每份信封仍各自过 ed25519 验签。被篡改的
      索引最多让设备多拉几份装不上的信封（信封地址必须与索引同协议 / 主机 / 端口），或拿不到更新
      （等价于断网）。单次刷新最多补 32 份，落后更多时分几次启动追平。
  - 例：`./gradlew assembleRelease -PDA_SIGNATURE_PUBKEY_B64=<base64> -PDA_SIGNATURE_UPDATE_URL=https://github.com/<owner>/<repo>/releases/latest/download/index.json`
- **持久化（信封链）**：落盘的是**按应用顺序排列的信封链**（`noBackupFilesDir/signature/update.json`，
  JSON 数组），不是最后一份——增量只含相对其基线的条目，单存最后一份时重启后必然
  `delta base mismatch`、此前应用的增量全部丢失（2026-12-15 审计返修）。
  启动时逐份重走 `SignatureStore.apply` 全量重验并按序回放：通过的装载；内置基线已含的（app 升版）
  跳过；遇不合规信封即截断——其后全部作废，文件改写为存活的前缀，logcat 记 `chain truncated at vN`。
  公钥未配置或不可用时原样保留文件（等后续版本装配后恢复）。落盘只保留自最后一份全量信封起的部分。
  **运营约定：每 10 次增量左右发一次全量信封**——这是落盘链的体积约束（与在线补齐无关）：纯增量会让
  链只增不减，超过 4MB 读盘上限后整链被弃、回退内置基线。
  残余边界：root 可删除该文件（回退基线），或把链截短成一段更旧但签名有效的序列（版本仍须高于内置基线）。
- **手动导入**：更新文件 JSON 走 `SignatureImport.import(text)`——与在线更新同一验证/装载/落盘路径
  （`ScanOrchestrator.importSignatureUpdate`，两条调用方串行化）。
- 失效条目：置 `until`（框架版本区间），不需要代码变更。

### 发布流程：GitHub Release 资产

信封与索引都放在 Release 资产上。编进 APK 的地址固定为：

```
https://github.com/<owner>/<repo>/releases/latest/download/index.json
```

- **Latest 的 app Release 始终带齐全部信封 + `index.json`。** GitHub 的 latest 不能指向没有 APK 的页面
  （与 release-hygiene 契约冲突），所以数据库单独更新**不新建 Release**——把新信封传到当前 Latest 并覆盖它的
  `index.json`；每次 app 发版后对新 tag 再发布一次。忘了发，`scripts/check_release_hygiene.sh` 第 5 项会拦。
- 索引里的信封地址是带 tag 的不可变地址，与索引同在 `github.com`（设备只保留同源条目）。取资产要经过两次
  重定向（`releases/latest` → 带 tag 地址 → `release-assets.githubusercontent.com`），应用默认跟随。
- 信封文件随代码入库（`db/sigdb-vNN.json`，可审、可回溯）；索引在发布时由信封生成，不单独维护。
- **运营公钥入库**：`db/pubkey.b64`（X.509 SPKI 的 base64）——没有私钥的构建机（CI、别人的机器）靠它编出
  带更新通道的 APK，也用它离线核验已发布的信封。私钥永不入库。
- 发布后地址可能要等几十秒才从 404 转 200（GitHub 边缘缓存；不久前被探测过 404 的地址尤其明显），
  `publish` 会重试。反过来，删除或替换资产后旧内容也可能被继续取到约 1 分钟。
- ⚠️ 地址编进 APK 后改不了——要换位置只能发新版。目标设备若在中国大陆，GitHub 的资产域可能不通；
  失败只是退回内置库，但等于没有热更新。

工具 `scripts/sigdb.sh`（`tools/sigdb` 模块）：签名、验签、合并、索引规划全部复用应用侧实现，每份信封签完
都会用设备上同一段 `apply` 回放，装不上就不落盘。

```bash
# 运营公钥：db/pubkey.b64（随信封入库）。私钥离线保管，永不入库。
# 2026-12-15 生成密钥，v20（开通通道的空增量，无条目变更）首发到 v0.4.2；2026-12-16 起的 v0.4.3
# 是第一个带更新通道的 APK（按下面的构建命令装配）。
# 重新生成密钥 = 换公钥 = 必须发新版 APK，别轻易做：
#   scripts/sigdb.sh gen-key --out ~/keys/sigdb-ed25519.pem
#   scripts/sigdb.sh pubkey --key ~/keys/sigdb-ed25519.pem > db/pubkey.b64
PUB=$(cat db/pubkey.b64)

# 每次更新：手编增量 payload（只含新条目，version 高于当前库）→ 签名 → db/sigdb-vNN.json
#   全量信封：scripts/sigdb.sh export > full.json，改完加 --full
scripts/sigdb.sh sign --payload delta.json --key ~/keys/sigdb-ed25519.pem
scripts/sigdb.sh verify --pubkey "$PUB"            # 整链回放
# → 提交 db/sigdb-vNN.json（PR）→ 合并后发布（目标缺省为 Latest；--tag <tag> 指定）：
scripts/sigdb.sh publish
```

带更新通道的构建：

```bash
./gradlew assembleRelease -PDA_SIGNATURE_PUBKEY_B64="$PUB" \
  -PDA_SIGNATURE_UPDATE_URL=https://github.com/<owner>/<repo>/releases/latest/download/index.json
```

设备侧确认（logcat，tag `SIG`）：`online signature refresh: Signatures updated to vN (effective immediately)`
→ 杀进程重启后 `signature db restored from disk: vN`；Scan 页的 `signature DB vN` 显示的是生效版本。

## 联网面与权限（2026-12-14）

app 声明的权限：`DETECT_SCREEN_RECORDING`（G5 录屏回调）、`INTERNET`、`ACCESS_NETWORK_STATE`
（后两者为普通权限，无运行时弹窗）。

> 此前 app 未声明 `INTERNET` 与 `ACCESS_NETWORK_STATE`：吊销列表拉取从未成功过（每次 EACCES 被
> 吞掉后按「列表为空」继续判定 `Trusted`），C11 的 VPN 探针恒不触发。两者已于 2026-12-14 补齐。
> 回环 socket 同受 `INTERNET` 管辖：补权限也让 C9 的 frida 控制端点探测第一次真正可建连（此前 `Socket()`
> 构造即 EACCES）。⚠️ 只认 `REJECTED <机制>` 的判据（2026-12-15，假服务验证）对真实 frida-server 全漏
> （2026-12-16 P8 实测：16.5.7–17.26.2 的控制端口回 HTTP 400，D-Bus 走 `/ws` WebSocket）。2026-12-16 起改两段式：
> 握手回 HTTP 400 → 追加 `/ws` 升级，`101` + 规定的 `Sec-WebSocket-Accept` 才算，只回 400 的不产出；
> 设备侧验证见 `docs/DETECTION_ACCURACY.md`。

| 行为 | 何时联网 | 目标 | 保护 |
|---|---|---|---|
| L1 / L2 扫描 | 不访问外网 | — | — |
| C9 D-Bus 握手探测（随每次扫描） | 仅本机回环 | `127.0.0.1:<端口>` | 流量不出设备；默认端口 27042 + 系统级监听端口（上限 20 个，API 28+ 仅默认端口）。每步等待上限 300ms，且只在端口开着时才等——端口关着零成本；真实端点在场时握手后的第一步恒等满，静默监听至多两步 |
| L3 keybox 吊销列表 | 仅 L3 扫描、且本地无 max-age 内缓存时 | `https://android.googleapis.com/attestation/status` | TLS 钉 GTS Root R1–R4 的 SPKI（`GooglePins`）；响应 ≤1MB；主机写死——换成别的主机直接拒绝 |
| 特征在线更新 | 仅当配置了 `DA_SIGNATURE_UPDATE_URL`，每进程启动后一次 | 发布方地址 | ed25519 端到端验签 + 版本单调（不 pin：主机由发布方决定） |

吊销检查的降级链（`CrlStore.Source`）：

0. **拉取不在扫描的关键路径上**：`CrlStore` 在后台线程拉取，扫描路径上至多等 1s（`fetchWaitMs`）；
   失败后退避 10 分钟。原因：端点不可达时连接会挂到 5s 超时，而 C13 自身只有 5s 预算——
   同步拉取会让这类网络下的每次 L3 都超时降级、丢掉整个硬件证明结论。
1. **LIVE**：本次（或 max-age 内的近期）在线核验。
2. **SNAPSHOT**：拉取未就绪或失败（离线 / pin 不符 / 响应损坏）时退到 `noBackupFilesDir/crl/status.json`，
   自保存起 7 天内可用；采集器 meta 标 `crl=snapshot`。
3. **UNAVAILABLE**：无快照或已超龄 → C13 标 DEGRADED（meta `crl=unavailable`）。
   **不产出 Finding**（C 级 Finding 会与 `attest.software_backed`(B) 同域共振造成误定性），不计分。
4. **时钟被回拨**：缓存 / 快照的「年龄」为负时无从判断新鲜度——缓存按过期重拉，快照按年龄未知处理
   （落到第 3 种，原因带 `clock set back`）。

pin 轮换：Google 若改用不在 `GooglePins.GTS_ROOT_SPKI` 内的根密钥，握手失败并表现为第 3 种降级
（可见，而非静默接受任意系统信任的 CA）。处置：从 `https://pki.goog/roots.pem` 重新计算
（`sha256(SPKI DER)`，`SpkiPins.of`），更新常量与 `GooglePinsTest` 的夹具，随版本发布。

## 发布装配清单（每次发版必做）

打 tag 前按 `docs/FP_CERTIFICATION.md` 核对同版 Pixel 8 真阳性、Redmi 13C 5G（`23124RN87C`）误报核准及 connected 套件结果。其他机型的历史档案用于扩展回归。

1. **自保护基准**。Debug 和经 Gradle 配置签名的 Release 在打包前生成 `assets/guard-v1.bin`。
   用最终分发证书构建，检查打包任务的 `[SelfGuard]` 结果，并用 `apksigner verify --print-certs` 核对签名。
   未签名构建没有基准，禁止事后补签作为正式包。更换分发证书、DEX 或分包方式后重新构建并验证。
2. **Google attestation 双根 PEM**：装配 `AttestationVerifier(roots)`（旧 RSA 根 + 2026-02 起
   ECDSA P-384 新根）；未装配时 C13 走 Degraded（不误报）。
3. 更新密钥（ed25519 公钥）：经 Gradle 属性 `DA_SIGNATURE_PUBKEY_B64` 注入（见「特征热更新运营」）。
   仓库内不存在签名私钥；信封 `version` 必须等于 `payload.version`。
4. keybox 黑名单/机型基线随特征数据下发。
5. **发版后发布特征库**：`scripts/sigdb.sh publish --tag <新 tag>`——编进 APK 的更新地址指向
   `releases/latest/download/index.json`，新 Release 不带齐信封 + 索引，已装设备的更新通道即断。

## 排障速查

| 症状 | 根因 → 处置 |
|---|---|
| 模拟器 props 测试进程崩溃 | 旧 `__system_property_read` 遇超长属性名 → 已双路径（26+ callback） |
| `reboot` 探针进程 SIGSYS | seccomp 白名单外 → 已 fork 隔离（父进程收割） |
| C7 找不到自身库 | `extractNativeLibs=false` → 已 solist 基址 + zip 抽取 |
| GOT 校验误报 memcpy | IFUNC 运行时变体 → 样本已排除 IFUNC 族 |
| 属性条目命中默认值 | 条目缺 `valueContains` → 加值条件 |
| L3 的 C13 显示降级，meta `crl=unavailable` | 吊销列表既拉不到又无有效快照（离线 / Google 端点不可达 / pin 不符 / 快照超 7 天）→ 联网后重扫；持续出现则核对 `GooglePins` 是否需随 Google 根轮换更新。**不是证据，不计分** |
| 某采集器 BLOCKED，meta `error` 含 `collector timeout` | 超过引擎单采集器预算（默认 10s，自扫描起点计）被降级 → 看该采集器自身耗时。**不是证据，不计分**；其余采集器结果照常保留 |
| 导入特征文件被拒 `update channel not configured` | 构建时未配置 `DA_SIGNATURE_PUBKEY_B64` → 配置后重新构建 |
| 导入特征文件被拒 `update channel unavailable: … not a valid Ed25519 public key` | 公钥配了但不可用（坏 base64 / 非 Ed25519 的 X.509 公钥）→ 看 logcat tag `SIG` 的 `configured signature key is unusable`，重新导出公钥 |
| logcat `SIG`：`persisted signature updates not loaded: chain truncated at vN: …` | 信封链在 vN 处断裂：vN 及其后被弃，vN 之前的已恢复 → 核对发布序列；`base mismatch` 说明漏发了中间版本的增量 |
| logcat `SIG`：`online signature refresh: Import rejected: …` | 在线拉到了信封但没装载（版本没升 / 基线不匹配 / 通道不可用）→ 更新没有生效，按原因处理 |
| logcat `SIG`：`online signature refresh: … stopped: delta base mismatch …` | 索引缺了中间版本，或有条目因不同源被丢弃 → 核对索引是否完整、信封地址是否与索引同协议 / 主机 / 端口 |
| 导入特征文件被拒 `envelope version … not covered by signature` | 信封外层 `version` 与 `payload.version` 不等 → 签名工具需把两者写成同值 |
| 页面显示 `Scan failed: …` | 扫描线程内未捕获异常（2026-12-14 之前是进程直接崩溃，现在可见可重试）→ 看 logcat tag `SCAN` 的 `scan failed` |
| 设备测试 `TimingProbeTest` 通过，但 logcat `DetectAnyTiming` 有 W 级「超线但最快的一轮被 CPU 饿死」 | 环境负载让 L2 超过了参考上限（最快一轮的墙钟 > 进程 CPU 时不判失败）→ 安静时重跑确认。安静时仍超线才是回归——注意等待型回归在忙时与被抢占同形，只有安静时才暴露 |
| instrumentation 报 `Process crashed.`，crash 缓冲区里却没有 tombstone | 系统低内存杀手杀掉了测试进程（`lowmemorykiller: Kill 'com.detectany.app' … low on swap and thrashing`）——不是 app 崩溃。模拟器上给 AVD 加内存（`detectany_demo` 的 1.5G 不够，交换区十几分钟即打满）；真机换设备或清后台 |
| 长跑的设备测试在 Mac 上无端挂起几小时 | 接电池时空闲即睡（`pmset -g log` 里能看到 Maintenance Sleep），客体时钟醒来后一跳 → 跑测试时套 `caffeinate -i` |
| 干净设备 `fp_certify.sh` 报 `frida.dbus.port27042`(B) | 多半是此前做真阳性时起的假 D-Bus 服务没清干净（孤儿 `nc`，下一次扫描应答一次即退出）→ 握手确认：`adb shell 'printf "\0AUTH\r\n" \| nc -W 2 127.0.0.1 27042'` 须输出 `Connection refused`；仍在应答就 `pkill -f 'nc -l -p 2704[2]'` 后重跑。进程名 grep 查不出它（`ps -A` 的进程名在行尾）。设备上没起过假服务却仍在应答 → 27042 上确有 D-Bus 服务，按真阳性取证 |
