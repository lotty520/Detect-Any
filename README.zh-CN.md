<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/assets/brand/shark-logo-dark.svg">
    <img src="site/assets/brand/shark-logo.svg" width="224" alt="Shark">
  </picture>
</p>

[English](README.md) · 简体中文

# Android 设备完整性检测

**Shark 同时展示风险信号与检测覆盖范围。** 结果可能包含 Root、代码钩子或运行时插桩等风险类别。Android 客户端、SDK 和观测协议开源，每次检测经你同意后由 Shark 服务在线判定。

[**体验三组样本**](https://shark.pvxhome.com/) · [**下载 APK v0.8.0**](https://github.com/lotty520/shark-android/releases/download/v0.8.0/Shark-v0.8.0.apk) · [**评估 SDK 接入**](online-sdk/README.md#evaluate-the-sdk-locally) · [隐私说明](site/privacy.md#中文说明)

Android 7.0 及以上 · ARM 32/64 位 · [安装和校验](#安装和校验) · [项目文档](https://lotty520.github.io/shark-android/) · [Apache 2.0](LICENSE) · [![Android CI](https://github.com/lotty520/shark-android/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lotty520/shark-android/actions/workflows/ci.yml)

## 先看检测结果

[网页演示](https://shark.pvxhome.com/)使用固定合成样本，无需安装应用，也不会扫描你的手机。样本中的检查项数量与安卓应用不同。

| 样本结果 | 如何理解 |
| --- | --- |
| **0 分 · 低风险** | 完成 4 / 4 项，本次覆盖的检查没有产生风险分。 |
| **14 分 · 发现风险信号** | 完成 3 / 4 项，出现运行时插桩信号，覆盖不完整，未评级。 |
| **无评分** | 完成 4 / 4 项，仍缺少必要证明，无法判定。 |

零分只适用于本次覆盖的范围。无法完成的检查不能用来排除风险。[查看能力边界](site/boundaries.md) · [查看 SDK 结果字段](online-sdk/src/main/java/com/detectany/online/OnlineSdk.java)

## 安装和校验

安装前，请将 APK 的 SHA-256 摘要与 [SHA256SUMS](https://github.com/lotty520/shark-android/releases/download/v0.8.0/SHA256SUMS) 及 [v0.8.0 发布说明](https://github.com/lotty520/shark-android/releases/tag/v0.8.0) 中的值逐字核对。[校验命令](site/build.md#install-the-signed-app) · [发布版源码](https://github.com/lotty520/shark-android/tree/v0.8.0)

> **从 Detect-Any v0.7.0 迁移时，请先导出要保留的报告。** 新旧版本签名不同，必须卸载旧版后再安装 Shark。卸载会删除旧版的本地数据。

## 选择检测级别

每次真机检测都要单独授权。应用会通过 HTTPS 向**马来西亚吉隆坡**的 Shark 服务提交观测数据。发送前可以取消，已发送的数据无法撤回。[查看完整的中文隐私说明](site/privacy.md#中文说明)

| 级别 | 安卓应用检查和可能发送的数据 |
| --- | --- |
| **L1 快速检测** | 文件路径、系统属性、本应用签名证书、安装包摘要和跟踪状态。不读取下面两份清单。 |
| **L2 全面检测** | 在 L1 基础上增加运行环境、网络、SIM、显示及输入设备信息，以及可见第三方应用原始包名、第三方无障碍服务组件名称及其配置和启用状态。两份清单可能暴露应用使用情况和辅助需求。 |
| **L3 深度检测** | 在 L2 基础上增加启动和补丁信息，以及可用时的硬件证明证书链。证书链可能含序列号，私钥留在手机上。 |

独立安卓应用声明了 `QUERY_ALL_PACKAGES`，SDK 和示例宿主均不声明该权限。公开应用不含私有匹配名单。仅命中包名不会加分，也无法验证第三方应用的实际内容。

## 开发与接入

[安卓应用](app/src/main/kotlin/com/detectany/app/MainActivity.kt)请求本次授权，[SDK](online-sdk/README.md)取得一次性凭据后按 [v6 协议](protocol/OBSERVATIONS_V6.md)提交观测。Shark 服务执行风险规则、核验硬件证明并返回摘要。客户端校验回执后才显示分数，不离线评分，不自动重发。

**准备接入自己的应用？** 可以先[在本地运行合成测试](online-sdk/README.md#evaluate-the-sdk-locally)，再阅读 [Kotlin](tools/online-host/src/main/java/com/detectany/example/KotlinHost.kt) 或 [Java](tools/online-host/src/main/java/com/detectany/example/JavaHost.java) 示例。候选 SDK 可从源码构建，生产服务接入和应用登记需要另行安排。

构建开发版需要 JDK 17 及以上、Android SDK 35、NDK 25.2.9519653 和 CMake 3.22.1。

```sh
./gradlew :app:assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

调试包使用独立应用 ID，可以逐档查看授权说明并取消。L3 需要服务方预先登记签名才能确认受信应用身份。[构建与测试指南](site/build.md) · [协议概览](protocol/README.md)

## 参与项目

[反馈真机结果](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml) · [报告误报或漏报](https://github.com/lotty520/shark-android/issues/new/choose) · [提出接入需求](https://github.com/lotty520/shark-android/issues/new?template=feature-request.yml)

提交反馈需要登录 GitHub，Issue 公开可见。请用虚构示例描述接入需求，省略客户资料、设备标识、应用清单、截图和原始报告。[贡献指南](CONTRIBUTING.md) · [私密报告安全漏洞](SECURITY.md)
