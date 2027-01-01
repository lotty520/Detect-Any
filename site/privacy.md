---
description: See what each Shark check can send to Kuala Lumpur, including app names, accessibility service data and hardware certificates. Every check requires your approval.
---

# What leaves the phone

[中文说明](#中文说明)

The [browser demo](https://shark.pvxhome.com/) uses three synthetic samples. It does not scan your phone. The following details apply to the **Shark Android app**.

Each check requires your approval. Review the selected level and expand **View data details** before you decide. You can dismiss the notice without starting a check. **L1 skips the lists of apps and accessibility services.** All levels use the online service.

## Where data goes

After approval, the app requests a one-use ticket for the selected level and purpose. With that ticket it submits observations once over HTTPS to `shark.pvxhome.com` in **Kuala Lumpur, Malaysia**. All levels use plan 5002. Cancel before submission to stop the transfer. Sent data cannot be recalled. There is no offline queue, automatic retry or local score.

The service processes raw observations in memory. Its stated retention policy excludes request bodies, certificate chains and tickets from application logs and databases. Network infrastructure sees your IP address and providers may retain connection metadata.

## L1 · Quick check

The app can send raw file paths and read states, system property names and values, code measurements and tracing status. Since build 27, every level includes the app signing certificate and the SHA-256 digest of the installed APK when available. The APK itself stays on the phone.

## L2 · Full check

L2 includes L1 and adds the following information. Some fields depend on Android version, permissions and availability.

- **Apps and accessibility.** Since build 25, L2 and L3 send raw package names of visible third-party apps and the package and class names of third-party accessibility services, including configured and enabled states. These can reveal app use and accessibility needs. The lists exclude system apps, their updates and unresolved owners. Shark matches names in memory for this check. No accessibility events are collected.
- **Display and input.** Display changes, recording visibility for Shark's window, display and input device names and IDs, and mouse support may be sent. Foreground touch metadata includes event flags, the input device ID, virtual device status and whether a mouse button went down. The reader excludes coordinates, typed text, key presses and screen content.
- **Device and runtime.** Model, build fingerprint, hardware identifiers, mounts, system certificates, memory mappings, process name prefix, runtime class, process groups, debugging settings, CPU details, sensor names and timing, battery and hardware readings.
- **Names and paths.** The app's package name and Android user ID (UID), other packages sharing the UID, profile type, installation and data directories, open file paths and socket metadata. Android 7–9 can also expose local socket names. Names and paths can reveal other apps.
- **Network and region.** Network settings, SIM slot states, SIM and network regions, whether the carrier name is empty, and regional settings. The check includes the availability of 19 network, SIM, region, battery, process and thread inputs. These fields omit proxy addresses, VPN package names and carrier text.

## L3 · Deep check

L3 adds the declared boot lock state, security patch month, Android launch version group and a fresh hardware attestation certificate chain when available. It can include the package name, signing digest and certificate serial numbers. The temporary private key stays in Android Keystore. The app sends proof status and, when available, operation time up to five seconds. [Hardware proof and risk are reported separately](boundaries.md).

## App and SDK differences

Since build 27 the standalone Android app declares `QUERY_ALL_PACKAGES` for app visibility. Android can still restrict results. The SDK and example host do not declare this permission. The default SDK flow skips both lists. A host must explicitly select inventory and obtain consent for that round. A configured host can supply one existing matched port. The public app does not initiate port probes. [Review the SDK](https://github.com/lotty520/shark-android/tree/main/online-sdk).

Public builds contain no private matching table. A separate private evaluation build can match visible apps, signatures and content markers locally. With per-check approval, L2 and L3 send the list version, match states, and package and component class names of enabled accessibility services. It can check visibility of one fixed app directory without opening it and send the ordinal and state, omitting the path. These results can reveal app use.

## 中文说明

[网页演示](https://shark.pvxhome.com/)仅使用三组合成样本，不扫描手机。下文说明 **Shark 安卓应用**的传输范围。每次检测都要单独授权。选择级别后，可先点“查看数据明细”，直接关闭不会启动检测。三档都需要联网。**L1 不读取应用清单和无障碍服务清单。**

### 数据去向

应用在同意后申请一次性凭据，取得凭据后通过 HTTPS 向马来西亚吉隆坡的 `shark.pvxhome.com` 提交一次观测。三档均使用计划 5002。发送前可以取消，已发送的数据无法撤回。应用不离线排队、不自动重发，也不在本地评分。

服务按其留存说明在内存中处理原始观测，请求正文、证书链和凭据不写入应用日志或数据库。网络基础设施可见来源 IP，网络服务商可能保留连接记录。

### L1 快速检测

可发送原始文件路径和读取状态、系统属性名称及原值、代码测量和跟踪状态。自版本码 27 起，三档均在可用时发送本应用签名证书和已安装 APK 的 SHA-256 摘要。安装包本身留在手机上。

### L2 全面检测

包含 L1，并根据系统版本、权限和实际可用性增加以下信息。

- **应用及无障碍服务。** 自版本码 25 起，L2 和 L3 发送可见第三方应用的原始包名，以及第三方无障碍服务的包名、组件类名、配置及启用状态。这些信息可能暴露应用使用情况和辅助需求。两份清单排除系统应用、系统应用更新和归属不明项。服务只在本轮内存中匹配名称，不读取无障碍事件。
- **显示与输入。** 可发送显示变化、录屏中本应用窗口是否可见、显示设备和输入设备的名称与编号、鼠标支持情况。前台触控元数据包括事件标志、输入设备编号、是否为虚拟设备以及是否发生鼠标按下事件。不采集坐标、输入文字、按键内容或屏幕画面。
- **设备及运行环境。** 机型、系统构建指纹、硬件标识、挂载、系统证书、内存映射、进程名前缀、运行时类名、进程分组、调试设置、CPU 信息、传感器名称和采样计时、电池及硬件状态。
- **名称和路径。** 本应用包名及 Android 分配的用户编号（UID）、共用该编号的其他包名、用户配置类型、安装和数据目录、打开的文件路径及套接字信息。Android 7–9 还可能发送本机套接字名称。名称和路径可能暴露其他应用。
- **网络与地区。** 网络设置、SIM 卡槽状态、SIM 和网络地区、运营商名称是否为空、地区配置，以及 19 项网络、SIM、地区、电池、进程和线程输入的可用状态。这些字段不含代理地址、VPN 应用名或运营商原文。

### L3 深度检测

在 L2 基础上增加系统声明的启动锁定状态、补丁月份、首发 Android 版本分组和可用时的本轮硬件证明证书链。证书链可能包含包名、签名摘要和证书序列号。临时私钥留在设备的 Android Keystore 中。另发送证明状态和可用时的操作耗时，最长 5 秒。硬件证明与风险判定分开展示。

### 应用与 SDK 的区别

自版本码 27 起，独立安卓应用声明 `QUERY_ALL_PACKAGES` 来查询已安装应用，系统仍可能限制可见范围。SDK 和示例宿主不声明该权限。SDK 默认跳过两份清单，宿主须显式选择清单模式并取得本次授权。已配置的宿主可提供本轮已有的单个匹配端口。公开应用不主动连接探测端口。

公开版本不含私有匹配名单。独立的私有验收包可在本机匹配应用、签名及内容特征，经逐次授权后，在 L2、L3 发送名单版本、匹配状态及已启用无障碍服务的原始包名和组件类名。它还可检查一个固定目录是否可见，不打开目录，仅发送序号和状态，省略路径。这些结果可能暴露应用使用情况。
