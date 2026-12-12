# 快速开始（3 分钟）

本文只讲"怎么最快看到它能干什么"。原理和技术细节见 [技术文档](technical-reference.md)。

---

## 方式 A：免安装包（推荐给老师和学生）

**不用装 .NET，不用装任何东西。**

1. 到 [Releases](https://github.com/Steve20130802/AvFramework/releases/latest) 下载
   `AvFramework-v0.0.8-win-x64.zip`
2. 解压到任意目录（例如 `D:\AVFramework`）
3. 双击 **`AvFramework.App.exe`**

> 系统要求：Windows 10 / 11 **x64**。

**如果出现"Windows 已保护你的电脑"（SmartScreen）**

这是未签名程序的正常提示，不是病毒：

1. 点「更多信息」
2. 点「仍要运行」

包内附有 `SHA256.txt`，可以对照 Release 页面的校验值。源码完全公开，可自行编译比对。

**如果 360 / 腾讯管家报毒**

同上，属于"未知程序"的启发式拦截。处理方式：
加入信任 / 恢复区还原 → 再把解压目录加进白名单。详见 [常见问题](faq.md#被-360defender-报毒怎么办)。

---

## 方式 B：源码运行（推荐给开发者）

需要 [.NET 9 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)。

```powershell
git clone https://github.com/Steve20130802/AvFramework.git
cd AvFramework
.\run.bat            # 首次会自动编译
```

或者：

```powershell
dotnet run --project src\AvFramework.App -c Release
```

---

## 第一次打开看到什么

启动后主界面有 **7 个页签**：

| 页签 | 用途 |
|---|---|
| 扫描 | 选目录/文件/全盘，看进度与命中明细 |
| 隔离区 | 还原或永久删除被隔离的文件 |
| 日志 | 扫描 / 隔离 / 实时 / 系统的审计日志 |
| 实时防护 | 监控目录，发现威胁自动处置（默认只在演示目录内隔离） |
| 特征库 | 规则列表、导入 YARA、白名单、统计 |
| 增强防护 | 安静模式、启发式评分、云查杀 |
| 启动与防护 | 开机自启、自动隔离、快捷方式 |

**默认是"低打扰"配置**：自动隔离只在数据目录的 `demo` 子目录内生效，监控真实文件夹只会告警、不会动你的文件。

---

## 3 分钟看完整效果（不用自己准备病毒）

打开命令行（Win+R → `cmd`），进入解压目录，执行：

```powershell
AvFramework.App.exe --selftest
```

它会自动完成一次完整演示并打印报告（同时在当前目录生成 `selftest-report.txt`）：

1. 生成一组演示样本（含 EICAR 公开测试字符串等）
2. 扫描 → 命中 4 条规则 → 良性文件 0 误报
3. 隔离 → 校验副本已混淆 → 还原 → 再隔离并永久删除
4. 启动实时防护 → 新写入的样本被当场捕获
5. 启发式评分：混淆脚本 86 分命中、良性脚本 0 分
6. 通知策略：静默不弹 / 安静模式把 3 条告警合并成 1 条
7. 云查杀未配置时安全降级（不误判、不阻断）

看到最后一行 `SELFTEST RESULT: OK` 就说明整条链路在本机跑通了。

> 演示产物写在当前目录（`demo-sandbox/`、`demo-realtime/`、`demo-heuristic/`），可以直接删除。
> 没有任何操作会触碰系统目录或你的文档。

---

## 想看"查病毒"是什么感觉

命令行对任意目录做启发式评分（不执行、不上传、只读）：

```powershell
# 对系统目录抽样评分（预期 0 可疑）
AvFramework.App.exe --heuristic "C:\Windows\System32"

# 对任意目录评分，只列可疑项
AvFramework.App.exe --heuristic "C:\Users\你的用户名\Downloads"

# 灵敏度：Lenient（少报）/ Balanced（默认）/ Aggressive（多报）
AvFramework.App.exe --heuristic "D:\样本" --sensitivity Aggressive
```

输出形如：

```
[可疑]  86/100  Script D:\样本\dropper.ps1
          +22  脚本使用 Base64 编码命令（隐藏真实指令）（-EncodedCommand）
          +18  脚本动态执行字符串（混淆执行链）（IEX）
          +18  脚本从网络下载内容（DownloadString/WebClient）
```

每个分数都能对应到具体证据——这是这个项目设计上最刻意的一点：**不做黑箱判断**。

---

## 命令行速查

```powershell
AvFramework.App.exe                     # 打开图形界面
AvFramework.App.exe --selftest          # 全流程自检（推荐第一次跑）
AvFramework.App.exe --scan <路径>        # 扫描文件/目录
AvFramework.App.exe --heuristic <路径>   # 启发式评分
AvFramework.App.exe --cloud-check <文件|哈希>   # 云端查证（需配置 Key）
AvFramework.App.exe --notify-sim        # 演示四种通知打扰级别
AvFramework.App.exe --benchmark --size-mb 200   # 内存基准
AvFramework.App.exe --db-stats          # 特征库统计
AvFramework.App.exe --db-import <文件>   # 导入 YARA/JSON 规则
AvFramework.App.exe --db-import-bazaar  # 导入 MalwareBazaar 恶意哈希（需 Auth-Key）
AvFramework.App.exe --install-shortcut  # 创建桌面与开始菜单快捷方式

# 个人静默守护
AvFramework.App.exe --guard-enable      # 一键切到"安静干活"模式
AvFramework.App.exe --guard-status      # 本周期统计
AvFramework.App.exe --guard-report      # 查看本周安全报告

# 日常顺手操作（v0.0.8）
AvFramework.App.exe --analyze <文件>     # 单文件深度分析：类型/哈希/特征库/启发式证据
AvFramework.App.exe --check-update      # 检查是否有新版本
AvFramework.App.exe --install-shell-menu    # 添加资源管理器右键「用 AV Framework 检查」
AvFramework.App.exe --uninstall-shell-menu  # 移除右键菜单
```

> 除了命令行，日常还有两个更快的入口：
> - **右键**：资源管理器里右键任意文件 →「用 AV Framework 检查」
> - **拖放**：把文件或文件夹直接拖进主窗口，立刻开始扫描

> 想给自己电脑加一层安静守护？看 [个人静默守护](personal-guard.md)。

---

## 数据目录与卸载

| 内容 | 位置 |
|---|---|
| 配置、特征库、隔离区、日志、云缓存 | `%LOCALAPPDATA%\AvFrameworkDemo` |

**完全卸载**：

1. 托盘图标右键 →「退出」
2. 「启动与防护」页把开机自启设为「关闭」（如果开过）
3. 删除解压目录和 `%LOCALAPPDATA%\AvFrameworkDemo`
4. 删掉桌面/开始菜单快捷方式（如果创建过）

程序不注册系统服务、不装驱动、不写系统目录，删掉即干净。

---

## 下一步看什么

- 课堂/教研演示：[课堂演示指南](classroom-demo.md)
- 常见问题（报毒、误报、权限）：[常见问题](faq.md)
- 想知道原理：[技术文档](technical-reference.md)
- 想读人话版原理：[杀毒软件是怎么判断病毒的](articles/01-how-antivirus-works.md)
