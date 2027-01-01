<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/assets/brand/shark-logo-dark.svg">
  <img src="site/assets/brand/shark-logo.svg" width="212" alt="Shark">
</picture>

[English](README.md) · 简体中文

**Android 设备完整性在线检测。** Shark 延续 Detect-Any 项目，公开 Android 客户端、SDK 和观测协议，风险规则、硬件证明核验、评分与定性均由 Shark 服务执行。

[体验合成样本](https://shark.pvxhome.com/) · [查看隐私说明](site/privacy.md) · [反馈真机结果](https://github.com/lotty520/shark-android/issues/new?template=device-report.yml)

[下载 Shark v0.8.0 安卓安装包](https://github.com/lotty520/shark-android/releases/download/v0.8.0/Shark-v0.8.0.apk) · [发布说明及 SHA-256](https://github.com/lotty520/shark-android/releases/tag/v0.8.0)

安装前请对照 `SHA256SUMS` 校验文件。**从 Detect-Any v0.7.0 升级时，请先导出需要保留的报告。** 新旧版本签名不同，需要卸载旧版后再安装 Shark。卸载会删除本地数据。网页仅演示三组合成样本，不读取手机。

当前在线版的三档检测仅使用计划 5002。检测请求通过 HTTPS 发送到吉隆坡网关。真机每次检测均须单独同意，网页体验使用合成样本。公开 APK 和 SDK 不含私有包名名单。详见[数据协议](protocol/OBSERVATIONS_V6.md)。

从版本码 27 起，公开 Demo 通过 `QUERY_ALL_PACKAGES` 查询已安装的应用。SDK 和独立宿主不申请该权限。从版本码 25 起，应用在用户同意 L2 或 L3 后，会向吉隆坡的 Shark 发送可见第三方应用的原始包名、无障碍服务包名和组件类名、配置及启用状态。这些信息可能暴露应用使用情况和辅助需求。L1 不读取这两份列表。

## 构建与体验

需要 JDK 17 以上、Android SDK 35、NDK 25.2.9519653 和 CMake 3.22.1。支持 Android 7 以上 ARM 设备。

```sh
./gradlew :app:assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

打开 Shark，可分别查看 L1、L2、L3 的数据说明并取消。独立的私有验收包仅限指定测试设备使用。该包在 L2 和 L3 会向 Shark 发送已启用无障碍服务的原始包名和组件类名，由服务端判定。客户端不会切换至旧计划或离线评分。

调试包使用独立应用 ID。L3 要求服务方预先登记应用签名，自行编译且使用其他签名的 APK 无法证明受信应用身份。

## 阅读结果

只有通过校验的服务端判定才显示风险分。零分只适用于本轮覆盖范围。证据不足、覆盖受限与送达未知会分别提示。失败后不会离线补分或自动重发。

参阅[能力边界](site/boundaries.md)、[SDK 接入](online-sdk/README.md)、[贡献指南](CONTRIBUTING.md)及[私密漏洞报告](SECURITY.md)。客户端采用 [Apache 2.0](LICENSE) 许可。
