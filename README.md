# AV Framework

**一个能跑、能读、能改的杀毒引擎教学框架**（C# / .NET 9 + WPF）

签名匹配 → 启发式评分 → 云查杀，三层检测链路全部可替换；附带特征库工具链、隔离区、实时防护与 242 个测试。

> ⚠️ **它不是可日常使用的杀毒软件。** 内置规则来自公开社区（631 条），没有内核驱动、没有云样本库、没有人工分析团队。
> 请勿用它替代 360 / 火绒 / Windows Defender。它适合**理解原理、课堂演示、课程设计、二次开发**。

---

## 它适合谁？

| 你是 | 它能给你什么 |
|---|---|
| 信息科技老师 | 一条命令跑完整检测链路，有[课堂演示指南](docs/classroom-demo.md) |
| 想搞懂原理的学生 | 可读的分层代码 + [人话版原理文章](docs/articles/01-how-antivirus-works.md) |
| 要交课程设计 / 毕设的 | 现成可跑基线：扫描引擎、YARA 子集、隔离区、测试套件 |
| 想二次开发的 | 实现一个 `IFileAnalyzer` 就能接入新检测引擎 |

**不适合**：想装个杀软保护电脑的人。请用 Defender 或商业产品。

---

## 3 步跑起来

### 免安装包（推荐，不需要装任何环境）

1. 到 [Releases](https://github.com/Steve20130802/AvFramework/releases/latest) 下载 `AvFramework-v0.0.6-win-x64.zip`（约 66 MB）
2. 解压到任意目录
3. 双击 `AvFramework.App.exe`

Windows 10/11 **x64**。提示"Windows 已保护你的电脑"时：更多信息 → 仍要运行（未签名程序的正常提示，包内附 SHA-256）。

### 源码运行（开发者，需要 .NET 9 SDK）

```powershell
git clone https://github.com/Steve20130802/AvFramework.git
cd AvFramework
.\run.bat
```

### 3 分钟看完整效果

```powershell
AvFramework.App.exe --selftest
```

自动跑完：生成演示样本 → 扫描命中 → 隔离 → 还原 → 永久删除 → 实时防护捕获 → 启发式评分 →
通知合并 → 云查杀降级，最后输出 `SELFTEST RESULT: OK`。全程只操作演示目录，不碰系统文件和你的文档。

---

## 它能做什么

| 能力 | 说明 |
|---|---|
| **签名匹配** | SHA-256 / 十六进制 / 文本 / 正则，外加**自研 YARA 子集引擎**（无原生依赖）；631 条内置规则 |
| **启发式评分** | 对未知文件做 0-100 分结构评分：加壳节区、W+X 段、危险导入组合、脚本家族混淆；**每一项都给证据** |
| **云查杀**（默认关） | SHA-256 云端查证：VirusTotal + MalwareBazaar 多引擎共识；**只发哈希，不上传文件** |
| **实时防护** | 监听目录，发现威胁自动隔离（默认仅在演示目录内）；托盘常驻 |
| **隔离区** | 混淆存储、可还原（内容与原始字节一致）、可永久删除 |
| **安静模式** | 告警合并、每小时限频、全屏免打扰——默认不打扰你 |
| **特征库工具链** | 导入/导出 JSON + YARA、校验、去重、白名单、统计、热重载 |
| **工程化** | 242 个 xUnit 测试、无界面全流程自检、内存基准、开机自启、单文件打包 |

### 几个硬指标（本机实测，可复现）

| 指标 | 数值 |
|---|---|
| 内存占用与文件大小 | **无关**（流式分块匹配，200 MB 文件增量约 12 MB） |
| 规则编译 | 631 条首次约 1.9 秒，之后进程内缓存 |
| 误报守门 | `C:\Windows\System32` 200 文件 **0 误报**；真实 Electron 应用 200 文件 **0 误报** |
| 测试 | 242 / 242 通过 |
| 自检 | `SELFTEST RESULT: OK（警告 0 项）` |

详细数据与复现步骤见 [技术文档](docs/technical-reference.md)。

---

## 文档

| 文档 | 内容 |
|---|---|
| [快速开始](docs/quick-start.md) | 安装、首次体验、命令行速查、卸载清理 |
| [课堂演示指南](docs/classroom-demo.md) | 8 分钟演示流程、讲解词、学生提问应答、课后作业 |
| [常见问题](docs/faq.md) | 被 360 报毒怎么办、会不会删文件、误报处理、要不要联网 |
| [技术文档](docs/technical-reference.md) | 架构、YARA 支持矩阵、验收数据、完整修复记录、版本历史 |
| [独立误报复核报告](docs/fp-verification-report.md) | 12 个系统 DLL 的独立复核结果 |

### 技术文章

1. [杀毒软件是怎么判断一个文件是病毒的？](docs/articles/01-how-antivirus-works.md)
2. [我用 C# 写了个杀毒框架：YARA 子集引擎、流式匹配与 242 个测试](docs/articles/02-build-av-framework.md)
3. [一次真实的误报排查：为什么我们把 JavaScript 排除在启发式之外](docs/articles/03-false-positive-postmortem.md)

---

## 刻意不做的事

| 不做 | 原因 |
|---|---|
| 内核 minifilter 驱动（写前拦截） | 未签名驱动在 x64 Windows 上装不进内核，强行实现只会蓝屏 |
| 冒充 360 私有云 / QVM 模型 | 没有公开 API、没有训练模型；云查杀借多引擎共识，启发式是可解释规则评分 |
| PUA / 破解软件 / 外挂检测 | 教学场景不需要，且会制造大量误报口碑问题 |
| 遥测 / 后台自动更新 | 违背"安静"定位，也没有必要 |

---

## 安全护栏

内置规则是公开的演示/社区规则，因此**自动隔离默认只在数据目录的 `demo` 子目录内生效**；
监控真实目录（下载/文档/桌面）时命中只告警、不动文件。启发式结论默认 `AutoQuarantineAllowed = false`。

这些保守默认值来自一次真实事故：早期版本曾在测试中误隔离真实文件，之后加了两道护栏并补了 10 个安全测试。

---

## 目录结构

```
src/AvFramework.Core/       引擎（无 UI 依赖，可独立复用）
  Signatures/               特征库、YARA 子集解析、流式匹配
  Heuristics/               启发式评分
  Cloud/                    云查杀（多服务商 + 共识 + 缓存）
  Notifications/            安静模式
  Scanning/ Quarantine/ RealTime/ Settings/ Logging/
src/AvFramework.App/        WPF 界面（7 个页签）+ CLI
tests/AvFramework.Core.Tests/  242 个 xUnit 测试
docs/                       文档与文章
tools/                      打包、编码检查、图标生成
```

---

## 许可证与免责

本项目为**开源免费、非商用**的教学演示框架，不提供任何安全保证。

内置特征规则来自公开社区：
- [Yara-Rules/rules](https://github.com/Yara-Rules/rules)（GPLv2）——若再分发请保留其许可证与来源
- 其余 webshell 规则来自各自公开来源，见特征库的 `Source` 字段

使用本软件造成的任何后果由使用者自行承担。**它不能替代任何商业安全产品。**
