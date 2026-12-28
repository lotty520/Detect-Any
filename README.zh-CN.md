# Detect-Any

[English](README.md) | **简体中文**

[![持续集成](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml/badge.svg)](https://github.com/lotty520/Detect-Any/actions/workflows/ci.yml)
[![Android 7.0+](https://img.shields.io/badge/Android-7.0%2B-3DDC84)](app/build.gradle.kts)
[![许可证 Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Detect-Any 是一款**无需 Root 权限的 Android 开源环境完整性检测工具**。它检查设备上的 Root、代码注入、虚拟化和远程控制迹象。每条证据都可以追溯到对应的检测规则和观察结果。

[**下载 APK**](https://github.com/lotty520/Detect-Any/releases/latest) · [中文文档](https://lotty520.github.io/Detect-Any/detection.zh-CN/) · [从源码构建](#从源码构建) · [提交真机反馈](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml)

**[在线体验](https://shark.pvxhome.com/)** · 用三组合成样本看看「风险分为零」和「无法评分」有什么区别。演示不会扫描你的设备。

## 快速开始

适用于运行 Android 7.0 及以上版本的 ARM 设备（`arm64-v8a` 或 `armeabi-v7a`）。[v0.7.0 安装包](https://github.com/lotty520/Detect-Any/releases/tag/v0.7.0)为调试版，供诊断测试使用。

1. 在发布页的 **Assets** 中下载 `.apk` 文件，确认文件的 SHA-256 校验值与发布说明一致后再安装。
2. 打开 Detect-Any，保留默认的 **L2 全面**，点击「开始扫描」。
3. 在「检测能力」中查看哪些检查受限。如有风险提示，点击扫描结果中的风险类型，进入「风险」页查看证据。

**原厂手机没有发现风险？** 也欢迎[提交真机反馈](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml)。只需提供机型系列、系统版本、应用和特征库版本、扫描级别、受限项和结果摘要。请勿公开截图、完整报告或设备标识。

![Detect-Any v0.7.0 的 L2 扫描界面和包含三类风险的示例报告](screenshots/social-preview.png)

<details>
<summary>为什么 4 条证据只显示 3 类风险？（12 秒演示）</summary>

其中两条都属于 `R101`（内核级 Root 迹象），另外两条分别是系统挂载变化和虚拟运行环境。

![L2 扫描演示，展示风险分数、按类型分组的证据和各项检查的完成情况](screenshots/demo-scan-v19.gif)

</details>

在「设置 → 界面语言」中可选择跟随系统、简体中文或 English。切换语言会保留本次扫描结果，规则标识和 JSON 数据也保持不变。

## 选择扫描级别

| 级别 | 检查内容 |
| --- | --- |
| **L1 快速** | 文件路径和系统属性 |
| **L2 全面**（默认） | 运行 12 个采集器，覆盖 L1 的检查项以及进程内存、代码完整性、设备设置、屏幕共享等 |
| **L3 深度** | 在 L2 基础上执行 Android 密钥证明，验证证书链，并将证明中的信息与本机检测结果交叉核对 |

## 读懂扫描结果

- **先看检查是否完整。** 如果部分检查受限或扫描未完成，低于 40 分时会显示「暂不评级」。扫描未完成时请重试。
- **结合证据解读分数。** 风险分数（0–100 分）反映证据强度，单条弱证据不足以定性。在「风险」页可按[证据等级](site/detection.zh-CN.md#证据等级与整机判定)筛选，点击单条证据可查看命中的规则和来源。
- **仅开启 USB 调试不会加分。**「开发与调试」下的 8 项状态和已安装应用的名单匹配结果均不计分。
- **v0.7.0 之后的 `main` 分支**每轮只采样一次自身跟踪状态。 R204 表示采样时本进程可见跟踪关系。R203 表示插桩迹象，仅发现本地端点无法确认 Frida 正在本应用内执行插桩。

`main` 分支在 v0.7.0 发布后新增了 [ROOT 专项结论](site/detection.zh-CN.md#root-专项结论)。「疑似 ROOT」汇总同一次扫描中的相关线索，不额外计分，也不足以确认设备已 Root。

## 隐私与联网

L1 和 L2 可以离线运行，部分检查会通过回环地址访问本机服务。启用签名特征库更新的版本可能在启动时访问 GitHub。L3 可能从 Google 获取公开的证书吊销列表。

在「设置 → 导出报告」中可将最近一次扫描保存为 [JSON 文件](site/detection.zh-CN.md#json-报告版本-3)。分享前请先检查文件内容，规则标识和框架名称仍可能透露设备上安装了哪些软件。

[私密报告安全漏洞](https://github.com/lotty520/Detect-Any/security/advisories/new) · [公开反馈误报、漏报或功能建议](https://github.com/lotty520/Detect-Any/issues/new/choose)

## 开发者接入

[Android 在线 SDK](online-sdk/README.md) 是独立的候选版本，用于将采集能力接入其他应用。公开接口仅提供需要配置服务端的 L1 评估，在线 L2 尚未开放。上面的安装包可以在本机运行 L2。

## 从源码构建

安装 JDK 17、Android SDK 35、NDK 25.2.9519653 和 CMake 3.22.1。将 `ANDROID_HOME` 设为 SDK 目录，或在 `local.properties` 中配置 `sdk.dir`。

```bash
git clone https://github.com/lotty520/Detect-Any.git
cd Detect-Any
./gradlew :app:assembleDebug
./gradlew test :app:verify16kAlignment
```

调试安装包位于 `app/build/outputs/apk/debug/app-debug.apk`。最后一条命令运行主机测试并检查 16 KB 页面对齐。真机测试步骤和模块说明见[构建指南](site/build.md)。

<details>
<summary>可选配置 · 调试包中的本地应用名单</summary>

Debug 构建默认打包已有的[本地应用名单](site/detection.zh-CN.md#本地应用名单)。构建时可添加 `-PDA_LOCAL_APP_LISTS=false` 排除名单。Release 构建始终排除这些名单。请勿公开包含私有名单的安装包和其他构建产物。

</details>

## 文档与贡献

- 中文指南 · [采集器一览](site/detection.zh-CN.md#采集器一览) · [风险代码](site/detection.zh-CN.md#风险代码)
- 技术文档（英文） · [威胁模型与能力边界](site/boundaries.md) · [准确性与测试](site/accuracy.md) · [两起原厂设备误报案例](site/essay-oem-fp-forensics.md)
- 参与项目（英文） · [贡献指南](CONTRIBUTING.md) · [如何反馈误报或漏报](CONTRIBUTING.md#report-a-finding)

## 致谢

感谢 [Chunqiu Detector](https://github.com/mingzun09/Chunqiu-Detector-Problem-solution) 和 [MagiskDetector](https://github.com/vvb2060/MagiskDetector) 提供的社区研究成果。抗篡改测试方法参考了 [OWASP 移动应用安全测试指南](https://mas.owasp.org/MASTG/)。

## 许可证

[Apache License 2.0](LICENSE)
