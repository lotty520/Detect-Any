# Detect-Any

[English](README.md) | **简体中文**

Detect-Any 是一款 Android 环境完整性检测工具，适用于运行 **Android 7.0 及以上版本**的 ARM 设备。无需向应用授予 ROOT 权限，即可检查设备上的 ROOT、代码注入、虚拟化和远程控制迹象。

[![许可证](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![最低 Android 版本](https://img.shields.io/badge/minSdk-24_(Android_7.0)-orange.svg)](app/build.gradle.kts)
[![16 KB 页面对齐](https://img.shields.io/badge/Page_Size-16KB_Aligned-green.svg)](site/build.md)
[![持续集成](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml/badge.svg)](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml)

## 快速开始

[![下载最新版 APK](https://img.shields.io/badge/Download-Latest_APK-3DDC84?logo=android&logoColor=white)](https://github.com/lotty520/Detect-Any/releases/latest)

1. 从 https://github.com/lotty520/Detect-Any/releases/latest 下载 APK 安装包，核对文件的 SHA-256 校验值是否与发布说明一致。
2. 安装并打开应用，保留默认的 **L2 全面**，点击 **开始扫描**。
3. 扫描完成后，点击感兴趣的风险类型，查看触发检测的具体证据。

![Detect-Any v19 扫描演示，展示扫描结果、风险类型和检测能力](screenshots/demo-scan-v19.gif)

在 **设置 → 界面语言** 中可以选择跟随系统、简体中文或 English。切换语言会保留本次扫描结果，规则标识、技术证据和 JSON 报告也会保留原值。

## 选择扫描级别

| 级别 | 检查内容 | 适用场景 |
| --- | --- | --- |
| L1 快速 | 文件路径和系统属性 | 快速检查常见的可见痕迹 |
| L2 全面 | 运行 12 个采集器，覆盖进程内存、设备设置等 | 日常检查设备环境，逐项查看风险证据 |
| L3 深度 | 在 L2 基础上执行 Android 硬件密钥证明 | 检查证书链，将证明中的设备信息与本机检测结果交叉核对 |

## 读懂扫描结果

1. **先看扫描是否完整。** 如果部分检查受限，可在「检测能力」页查看原因。如果提示扫描未完成，请重新扫描。
2. **结合证据解读分数。** 风险分数范围为 0–100，反映本次扫描收集到的证据强度。请结合风险等级和整机结论一起看。已安装应用的名单匹配结果单独展示，不计分。
3. **查看触发原因。** [风险类型](site/detection.zh-CN.md#风险报告)旁的括号数字表示观察项数量。在「风险」页展开对应类型，点击「筛选」按证据强度缩小范围。点击单条证据可查看命中的规则、采集器和原始观察值。
4. **查看开发与调试状态。** 完成 L2 或 L3 后，即使没有检出风险，也可以在「风险」页点击「开发与调试」，查看 8 项不计分的状态信息。

**如何理解「疑似 ROOT」？** 这表示发现了具体线索，但证据尚不足以确认设备已 ROOT。仅凭找不到 `su` 文件，也无法断定设备隐藏了 ROOT。整机结论综合所有风险，[ROOT 专项结论](site/detection.zh-CN.md#root-专项结论)不额外计分。

## 联网与隐私

L1 和 L2 可以离线运行。部分检查会通过本机回环地址访问设备自身的服务。启用签名特征库更新的版本可能在启动时访问 GitHub 检查更新。L3 可能从 Google 获取公开的密钥证明证书吊销列表。

分享导出的报告前，请先检查其中是否包含个人信息。

## 构建与测试

安装 JDK 17、Android SDK 35、NDK 25.2.9519653 和 CMake 3.22.1。将 `ANDROID_HOME` 设为 Android SDK 目录，或在本地 `local.properties` 中配置 `sdk.dir`。

```bash
git clone https://github.com/lotty520/Detect-Any.git
cd Detect-Any
./gradlew :app:assembleDebug
./gradlew test :app:verify16kAlignment
```

调试安装包位于 `app/build/outputs/apk/debug/app-debug.apk`，支持 `arm64-v8a` 和 `armeabi-v7a`。最后一条命令运行主机测试并检查 16 KB 页面对齐。真机测试步骤见[构建指南](site/build.md)。

已安装应用的名单匹配功能可选。Debug 构建默认打包已有的[本地应用名单](site/detection.zh-CN.md#本地应用名单)，可在构建时添加 `-PDA_LOCAL_APP_LISTS=false` 排除名单。Release 构建始终排除这些名单。请勿公开包含本地名单的调试安装包及其他构建产物。

## 项目文档

中文版检测指南的在线地址为 <https://lotty520.github.io/Detect-Any/detection.zh-CN/>。以下链接指向仓库中的文档，除检测指南外，其余为英文。

- [检测范围与评分](site/detection.zh-CN.md)介绍各采集器的检查内容和判定规则。
- [威胁模型与能力边界](site/boundaries.md)说明应用能观察到哪些迹象，以及哪些情况难以判断。
- [准确性与测试](site/accuracy.md)介绍如何用干净设备和已知阳性样本验证检测结果。
- [两起原厂设备误报案例](site/essay-oem-fp-forensics.md)记录误报的排查过程、原因和修复方法。
- [贡献指南](CONTRIBUTING.md)说明如何提交改动、运行测试和反馈问题。

## 许可证

本项目采用 Apache License 2.0，详见 [LICENSE](LICENSE)。

## 致谢

- Chunqiu Detector 社区研究项目 https://github.com/mingzun09/Chunqiu-Detector-Problem-solution
- vvb2060 的 MagiskDetector 项目 https://github.com/vvb2060/MagiskDetector
- OWASP 移动应用安全测试指南（MASTG）提供了抗篡改测试方法参考 https://mas.owasp.org/MASTG/
