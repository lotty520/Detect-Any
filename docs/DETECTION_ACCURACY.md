# 检测项准确性清单（2026-11-10 全量定级）

> 分级标准：**双验证**=真阳性+干净侧均有实证；**TP侧**=仅真阳性验证；
> **FP侧**=仅干净不误报验证（TP 未见过）；**未验证**=两侧均无实证；
> **不可达**=平台门控（现代 Android）；**未接线**=建成未接入生产；
> **策展**=机会型条目（宽松权限环境才可能命中，死探测为设计行为）。

## 一、真阳性已实证（TP 侧证据链）

| 检测项 | 证据 |
|---|---|
| prop.verified_boot_lie (A) | P8 深隐藏对抗组，2026-11-09 起多次稳定命中 |
| prop.zygisk_denylists (B) | P8 对抗组稳定命中 |
| app.sukisu / app.apatch (B) | P8 双 manager 包指纹命中（2026-11-10） |
| automation.unknown.* (C) | P8 三个非白名单无障碍服务命中（含 AnyDesk 变体兜底） |
| screenshare.adb_session / adb_enabled | P8 + 模拟器双环境命中 |
| app.fakecamera (C) | DRVCAM 官方 APK 正向验证（2026-11-10 装入→命中→卸载回落） |
| integrity.prologue.* (A) | 2026-11-06 P8 5×A 级真命中（定向 hook 被字节比对捕获） |
| emulator.* 族（qemu/build/hw/gl） | 干净模拟器 7 威胁即真阳性（模拟器确实是模拟器） |
| **frida.maps / frida.thread 族（B）** | **2026-11-11 云端式验证**：模拟器 adb root + frida-server 17.26.2 注入 app 进程 → 3×B 命中（frida-agent maps + gum-js-loop/gmain 线程名 + 第三防线） |
| **screenshare.scrcpy_hid（A）** | **2026-11-11 云端式验证**：scrcpy 5.0.1 uhid 键鼠模式 → InputDevice "scrcpy"×2 → A 级命中 |
| **screenshare.scrcpy_socket（A）** | permissive 模式实证（abstract socket @scrcpy_XXX 可见）；Enforcing API35 走门控不可达——与 ProbeCap 语义一致 |
| **path 族 6 族（C）** | permissive 模式实证：mkdir /data/adb/{ksu,tricky_store,ap,lspd,modules,pif.json} + chmod 755 → KernelSU/APatch(×2)/ZygiskNext/LSPosed/TrickyStore/PIF 六族全命中 |
| **screenshare.virtual_display_observed（C）/ shell_control（B）/ posture（C）（2026-11-19）** | **双验证（真机端到端）**：① 模拟器 VirtualDisplayTpTest 采集器级命中；② **Pixel 8 / Android 16 真机端到端**——app 落 scrcpy 虚拟屏（am start --display）→ debug 广播触发 L2（虚拟屏 UI 输入注入结构性不可用，input -d 双设备实证失效）→ DA-FIND 证据向量含 `screenshare.virtual_display_shell_control`（复合 B 全链路：onResume 供数→枚举→SHELL_OWNED→ADB 共现→定性）；③ 干净侧：模拟器 UI 全扫 + P8 对抗基线（9 findings）均零 virtual_display 命中 |
| network.vpn_active / network.proxy_set（C） | 2026-12-16 `23124RN87C` 真机：Clash 的 `tun0` 在线 → `network.vpn_active`，所连 WiFi 配有代理 → `network.proxy_set`，未多报其它项（两段探针 2026-12-14 补 `INTERNET` 前从未执行过） |

## 二、仅 FP 侧验证（干净不误报已证，真阳性从未见过）⚠️ 准确性盲区

| 检测项 | 级别 | 盲区说明 |
|---|---|---|
| frida.*（maps/thread/rwx） | B | ~~从未在装 Frida 的设备上正向验证~~ → 已补齐（2026-12-15 核对更正）：maps / 线程名 2026-11-11（模拟器 + frida-server 17.26.2 注入，见上表）；rwx.anon_clusters / external_mapping / glib_threads 2026-11-16（P8 改名 gadget 注入下三防线全中，见 REGRESSION 当日节）。四防线里 dbus（控制端点）对真实 frida-server 2026-12-16 实测：只认 `REJECTED` 的旧判据漏报，同日改两段式后命中（下一行） |
| frida.dbus.port*（B） | B | **只认 `REJECTED` 的旧判据对真实 frida-server 实测漏报（2026-12-16，v0.4.3 及之前）**：❌ P8 上 frida-server 16.5.7 / 17.9.1 / 17.15.2 / 17.18.0 / 17.26.2 以 root 监听 27042，对 D-Bus 握手一律回 `HTTP/1.0 400 Bad Request`——控制端点是 libsoup 上的 HTTP 服务（frida-core `lib/base/socket.vala` 的 `WebService`），D-Bus 走 `/ws` 的 WebSocket；旧判据 3 次全扫零命中。**两段式判据**（分支 `fix/dbus-ws-transport`，2026-12-16）：握手等不到应答就补发空行 → 回 400 → 另起连接发 `/ws` 升级，`101` + 对固定 Key 的规定 `Sec-WebSocket-Accept` 才算。实证：P8 上 17.26.2 3/3、17.18.0 / 17.15.2 / 17.9.1 各 1/1、16.5.7 稳定后 2/2；✅ 2026-12-17 干净模拟器（REGRESSION 当日节）：真实 17.26.2（root）instrumented 5/5 + 界面 94 分、旧式 `REJECTED` 回归 3/3、四种不应报的假端点各 3/3 不报、干净侧 10 轮 92 分 / 10 条 = 基线、设备测试 26/26。读等待 2026-12-17 由每步 100ms 提到 300ms（留余量：两段式要两步都等到，经 `adb forward` 量到应答离群值 91–262ms；干净设备零成本，有 frida 时 C9 多约一份预算）。⚠️ 新进程的冷启动首轮或重负载下，扫描撞引擎 10s 截止时 C9 连同 C6 / C7 被整体置 Blocked、不计分——当天观察到的每一次漏报（含 16.5.7 刚启动那一轮）都是这个机制，没有一次能归到读预算上；真机 `23124RN87C`（2026-12-17，最终包）：`fp_certify.sh` PASS ×3，旧式假服务 2/2、`/ws` 假端点 2/2（36 → 52 分定性）、只回 400 的 2/2 不报；2026-12-17 已先并入 main，`2607DRA18C` 用最终包的 `fp_certify.sh` 待补。下面「模拟应答」的各项工作只证明探针认得出假服务回的那句应答：2026-12-14 之前 app 无 INTERNET，回环 socket 也建不了（EACCES），本探测在设备上从未执行成功过。2026-12-15 模拟器（API 35）：客体内假服务回整行 `REJECTED EXTERNAL DBUS_COOKIE_SHA1 ANONYMOUS\r\n` → 命中 `frida.dbus.port27042`（安静 4/4、3/3；客体 CPU 被抢占时 4/4）；带同样字样的 HTTP 应答不命中（0/2 轮）；干净侧零产出（UI 正常启动 78 分 / 9 条、instrumented 多轮）；真静默监听（连着不应答）零产出。真机 `2607DRA18C`（Android 16）：shell 用户起假服务 → 2/2 命中（36 → 52 分定性），`fp_certify.sh` PASS；`23124RN87C`（Android 15，v0.4.3 发布包，2026-12-16）：同法 2/2（46 → 60 分定性），干净态 `fp_certify.sh` PASS ×2。**读预算**原为每端口 5ms，是按时延上限拍的：设备忙时（模拟器开机后繁忙时段）同一个握手只读到 43% 的应答——2026-12-15 改为总量 100ms 按候选数平摊、单端口下限 5ms（干净设备零成本，见 REGRESSION 当日节）。⚠️ 仍待：更早版本（<16.5.7）是否仍回 `REJECTED`（无样本）、改端口形态、API ≤27 多端口枚举的真机干净侧（会对系统级监听端口逐个握手）。应答判据 2026-12-15 按源码取证收紧为整行 `REJECTED <机制列表>`（frida-core 17.26.2 → Efni → frida-forks/glib `gdbusauth.c`——该段认证跑在 WebSocket 里，不在裸 TCP 上，2026-12-16 更正）；主机侧握手脚本与应答判定由 InstrumentProbeDbusTest / C9AnalyzerTest 以回环假服务端固定 |
| behavior.ksu_supercall / legacy_prctl | A/B | P8 是 APatch——KSU reboot 探针从未在 KSU 设备真命中 |
| behavior.apatch_supercall | B | 2026-12-21 P8 已确认 APatch 11142 运行。历史两轮无子探针诊断，新增两轮普通应用均已执行，NO_MATCH，errno=2。通道可用性未核实，四轮均待验证，见 REGRESSION E-003、E-007 |
| mem.known_path / injected_memfd / hidden_mapping / libart_cow / fd_data_adb | B/C | LSPosed/Zygisk 内存痕迹从未在真注入环境验证（P8 深隐藏不注入我进程） |
| screenshare.scrcpy_socket / scrcpy_hid / virtual_input | A/B | 从未连接真实 scrcpy 验证 |
| screenshare.recording_active | B | 系统录屏回调从未被真实录屏触发验证 |
| triple.svc_libc.* / java_native.* | A/B | 11-06 命中史为 prologue；三路 diff 的 TP 实证未见记录 |
| integrity.got_hooked / got_anon | A | 同上，GOT 槽位比对无 TP 史 |
| mem.maps_tampered（RWX 自探针） | A | 依赖 maps 篡改场景，无 TP 验证设备 |
| behavior.nativebridge_sticky / ptrace_residue / selinux_label.* | B/C | ZN/NyaZygisk/SELinux 域探针无对应真机 |
| emulator.cpu_mismatch / virtual.container.path | C | 无对应环境 |
| prop.area_anomaly | B | resetprop 痕迹扫描无对抗组验证 |
| mount.overlay.* / source_magisk / debug_ramdisk / fstype_cross | B/C | Magisk 挂载形态从未在真 Magisk 设备验证。P8 本轮已确认 APatch 运行，susfs 全隐藏状态未独立核实 |
| speedhack.clock_drift | B | 干净侧漂移 0ms 已证；加速外挂真机未测 |
| attest.cross.* / software_backed | A/B | ~~断链未接线~~ → **已接线（2026-11-12 审计修正：5ac1805 后 L3 实质判定，真机 TEE 已验）**；TP 侧对抗组（TrickyStore 实机）仍待补 |
| attest.keybox_revoked | A | **此前从未执行过**：app 未声明 INTERNET，吊销列表拉取恒 EACCES，被吞掉后按「列表为空」判 Trusted——「已核未命中」实为「没能检查」。2026-12-14 补权限 + TLS 钉根后生效；2026-12-15 模拟器四态实证：联网 `crl=live`（1875 条吊销序列号，快照落盘）→ 断网 `crl=snapshot` → 快照超龄或时钟回拨 `crl=unavailable`（不计分）。⚠️ 真阳性仍待：TrickyStore 实机的吊销 keybox |

## 三、不可达 / 未接线 / 策展

| 类别 | 条目 | 说明 |
|---|---|---|
| 策展（死探测为设计） | /data/adb 族路径 ×16 | **双锁实证（2026-11-11）**：stock Enforcing 下 SELinux MAC 拦截（root chmod 755 DAC 放行仍 EACCES——adb_data_file 域）；仅 permissive/定制 ROM/API≤8 可达。permissive 下六族全部真命中 |
| 策展（历史版本） | path.debug_ramdisk.magisk（until v26.x） | 数据策展字段，v27+ 设备自然 miss |
| 不可达 | frida.dbus 多端口枚举 | API28+ /proc/net/tcp EACCES（spec 已注明，27042 恒探测）；候选上限 20 且默认端口恒排首位（2026-12-15） |
| 不可达 | fs.susfs（API 29+） | `/proc/filesystems` 对不可信应用不可读——AOSP `app_neverallows.te` 自 `android10-release` 起把 `proc_filesystems` 列入屏蔽清单，`android11-release` 起写明「仅 mediaprovider_app 可读」；API 35 模拟器实证 `avc: denied { read }`。**此前记为「P8 的 susfs 隐藏了 /proc/filesystems」属归因错误**（2026-12-15 更正）：没命中是平台策略所致，与 susfs 是否隐藏无关。API ≤28 能否读到未验证；susfs 的定性实际只靠 `mount.fstype_cross.*` |
| 不可达 | sock.* 全部 6 条（现代设备） | /proc/net/unix 门控 DEGRADED；API≤8 或宽松环境可达 |
| ~~未接线~~ 已接线（窄） | mount.too_clean / stdev_deviation | deviceBaselines 已有 2 条（TAS-AL00 / Pixel 8，v13 起）并接入 MountCollector——其余机型无基线时维持不判；st_dev 跨重启稳定性仍未验证（消费侧 C 级） |

## 四、FP 侧验证完备项（干净双环境零误报实证）

battery×3 / sim×3 / geo / network.global_proxy / vpn_owner / sensor_constant /
prop.build_pair×6 / debuggable / test_keys / adb_session（开发者场景已知取舍）——
均在模拟器 70/7 基线 + P8 真机零 FP 实证（2026-11-10 四批扩展逐批验证）。

## 五、结论与处置

1. **TP 侧矩阵缺失是当前最大准确性盲区**：145 项中约 40 项仅有 FP 侧证据。
   2026-12-21 已在 Pixel 8 启动 13 项目标的矩阵验证，安装态覆盖 2/13（APatch、SukiSU-Ultra）。
   各层独立统计，运行态和隐藏组合仍缺有效样本。详见 `docs/REGRESSION.md` 和 `scripts/tp_plan.json`。
2. 分级纪律已达标：无越权分级（第十一轮后），A 级全部有物理不变量论证。
3. 不可达/未接线项已全部在 spec/catalog 标注，无虚假承诺残留。
