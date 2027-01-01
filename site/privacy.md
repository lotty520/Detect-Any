# What leaves the phone

Each check requires a new confirmation. The app first requests a one-use ticket for the selected level and integrity purpose. It then submits one HTTPS request to shark.pvxhome.com in Kuala Lumpur, Malaysia. Network infrastructure sees the source IP. The application service processes observations in memory. No request body, certificate chain or ticket is stored in application logs or a database.

Cancel before submission to stop the transfer. Requests already sent cannot be recalled. There is no offline queue or automatic retry.

## Controlled validation of plan 5002

All online checks require plan 5002. The gateway in Kuala Lumpur accepts controlled tests. Each device check needs separate approval. Network providers may retain connection metadata.
L1 can send raw paths, file states, system property names and values, the app certificate,
code checks and tracing state. L2 adds the device model, mounts, system certificates,
socket and runtime observations, process mappings, network settings, SIM and region facts,
battery and hardware readings, display changes, recording visibility and foreground input metadata.
The input reader captures flags and sources only, excluding coordinates, text, key presses and screen content.
L3 also sends the lock declaration, patch month, launch Android version group and fresh hardware certificate chain. It can include a package name, signing digest and certificate serial numbers. The temporary private key stays in Android Keystore.

From build 27, every approved check sends the signing certificate and SHA-256 digest of the demo APK. The APK remains on the phone. Starting with this build, the standalone demo declares `QUERY_ALL_PACKAGES` to query installed apps. The SDK and example host do not request this permission. Since build 25, approving L2 or L3 sends the raw package names of visible third-party apps and the package and class names of third-party accessibility services. These include which services are configured and which Android reports as enabled. This can reveal app use and accessibility needs. Shark matches the names in memory for the current check in Kuala Lumpur. These lists exclude system apps, their updates and unresolved owners. No accessibility events are collected. L1 skips both lists.

On L2 and L3, these observations are separate from local list matches. This check can send the app’s package name, Android app user ID (UID), other package names sharing that UID, installation and data directory paths, profile type, process groups, open file paths, CPU details, sensor names and timing, and debugging settings. On Android 7–9, it can also send local socket names. These names and paths may reveal other apps.

L2 and L3 include the availability of 19 network, SIM, regional, battery, process and thread
inputs. The network and SIM fields omit proxy addresses, VPN package names and operator text.
A configured host can supply one matched local port for this round. The public app does not
initiate endpoint probes. L3 includes the device proof status and, when available, its duration
up to five seconds. The check can return a result with limited coverage.

The private evaluation app matches visible apps, signing and content markers locally. L2 and L3 send the list version and app match states. With per-check approval, they also send raw package and component class names of enabled accessibility services to Shark. This can reveal accessibility needs. No accessibility events or screen contents are read.
One fixed app directory can be checked for visibility without opening it. Its path is omitted.
The match states and service names can reveal
app usage. Other fields, including paths, mappings and the L3 certificate chain, can contain names.
No list is included in public builds. There is no automatic retry or offline decision.

## 中文说明

从版本码 27 起，每档检测经同意后均发送本应用签名证书和完整安装包的 SHA-256 摘要。安装包本身留在本机。公开 Demo 通过 `QUERY_ALL_PACKAGES` 查询已安装的应用。SDK 和独立宿主不申请该权限。从版本码 25 起，Android 候选版仅在用户逐次同意 L2 或 L3 后，向吉隆坡的 Shark 发送可见第三方应用的原始包名，以及第三方无障碍服务的包名、组件类名、配置及启用状态。这可能暴露应用使用情况和辅助需求。服务端仅在本轮内存中匹配。两份列表均排除系统应用、系统应用更新及归属不明项。不读取无障碍事件。L1 不读取这两份列表。

在线版三档检测均使用计划 5002。吉隆坡网关支持受控验收，网络服务商可能保留连接记录。每次需单独同意，先获取一次性凭据，再经 HTTPS 向吉隆坡的 Shark 服务提交。网络基础设施可见来源 IP。服务在内存中处理原始请求。发送后无法撤回，不自动重试。

公开构建不含私有包名名单。私有包可检查一个固定应用目录的可见状态，不读取目录内容，仅传序号和状态。该计划需要逐次同意。L1 可发送原始路径、文件状态、属性名及原值、本应用签名证书、代码测量及跟踪状态。L2 还可发送机型、挂载、系统证书、套接字、运行环境、进程映射、网络设置、SIM 卡槽与地区信息、电池与硬件观测、显示变化、录屏可见状态和前台触控标志及来源。不会读取画面、坐标、按键或文字。L3 还会发送锁定状态、补丁月份、首发 Android 版本分组和本轮硬件证明链，可能包含包名、签名摘要和证书序列号。私钥留在本机。

私有验收包在本机匹配可见应用、签名及内容特征，可检查一个固定目录项的可见性，不读取目录内容。L2、L3 发送名单版本及应用匹配状态。每次明确同意后还会发送已启用无障碍服务的原始包名与组件类名供服务端判定，可能反映应用使用情况和辅助功能需求。不读取无障碍事件或画面。路径、映射或证明链仍可能包含名称。公开构建不含私有名单。

L2、L3 的以下观测与名单匹配结果属于不同字段。还可能发送本应用包名、Android 分配给应用的用户编号（UID）、共用该 UID 的其他包名、安装和数据目录路径、用户配置类型、进程分组、已打开文件的路径、CPU 信息、传感器名称和采样计时，以及调试设置。Android 7–9 上还可能发送本机套接字名称。这些名称和路径可能暴露其他应用。

L2 和 L3 还会发送 19 项网络、SIM、地区、电池、进程和线程输入的可用状态。网络和 SIM 字段不含代理地址、VPN 应用名或运营商原文。已配置的宿主可提供本轮匹配的单个本机端口，公开 App 不主动连接探测。L3 还会发送本轮手机端证明操作的状态及可用时长，最长 5 秒。判定结果可能只覆盖部分输入。
