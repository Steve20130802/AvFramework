# AV Framework · 技术文档

> 📄 本文档是项目的**完整技术参考**（架构、YARA 支持矩阵、验收数据、修复记录、版本历史）。
> 想先跑起来请看 [快速开始](quick-start.md)；想知道给谁用、怎么用请看 [项目首页](../README.md)。

**v0.0.8**

一个 **C# / .NET 9 + WPF** 的开源杀毒软件**框架演示**（非商用）。它提供病毒扫描产品的完整骨架：
多线程扫描引擎、可编辑特征库、隔离区、审计日志、实时防护接入口，并配有可自动化的单元测试与无界面自检。

> ⚠️ **定位声明**：这是一个**框架**，不是可用的杀毒软件，请勿用于生产环境的实际防护。
>
> 内置特征库当前含 **631 条规则**：625 条来自公开社区 YARA 规则集（[Yara-Rules/rules](https://github.com/Yara-Rules/rules)
> 的 webshell 与 CVE 利用特征）、1 条 EICAR 公开测试样本、5 条无害演示标记规则。
> 它**可以用**于检测已知 webshell 与漏洞利用工件（已通过独立复核），但规则覆盖面远不及商业产品，
> 也不能替代任何商业安全产品。

---

## 功能一览

| 模块 | 说明 |
| --- | --- |
| 多线程扫描引擎 | 目录 / 单文件 / 全盘扫描；`Parallel.ForEachAsync` 并发；进度事件；可随时中断；跳过符号链接避免循环 |
| 特征库 | JSON 规则，支持 **SHA-256 哈希 / 十六进制字节序列 / 文本片段 / 正则** 四种匹配；可改文件后“重新加载” |
| 隔离区 | 移入时对副本做 XOR 混淆并删除原文件，支持还原（重名自动改名）与永久删除；`index.json` 持久化 |
| 审计日志 | 按分类（scan / quarantine / realtime / system）写 JSONL 日志，内存保留最近 5000 条供界面查看 |
| **自动防护** | 实时防护基于 `FileSystemWatcher`，**发现威胁默认自动隔离**（界面可关闭）；托盘常驻，点 X 最小化而不退出 |
| **启发式评分** | 对特征库未命中的文件做静态结构评分（近似 QVM，但**规则加权、完全可解释**）：加壳节区、W+X 段、入口点异常、危险导入组合、脚本家族混淆 |
| **云查杀（默认关闭）** | SHA-256 云端查证：VirusTotal（70+ 引擎，其中含 360 / 腾讯 / 火绒的判定）+ MalwareBazaar；多引擎共识判定、本地缓存、每分钟限频；**只发送哈希，不上传文件内容** |
| **安静模式** | 告警合并 + 每小时限频 + 全屏/演示自动免打扰；"360 的强 + 火绒的静"里"安静"那一半 |
| **低内存占用** | 扫描与实时分析均为**流式分块匹配**，内存占用**与文件大小无关**（200 MB 文件增量约 12 MB） |
| **开机自启** | 两种方式可切换：当前用户 Run 键（免管理员）/ 计划任务（最高权限，需管理员）；自启后安静驻留托盘 |
| 界面 | WPF 七页签：扫描、隔离区、日志、实时防护、特征库、增强防护、启动与防护 |
| 质量保障 | xUnit 单元测试 282 项 + 无界面端到端自检（`--selftest`）+ 内存基准（`--benchmark`） |
| **快捷启动** | 双击 `run.bat` 一键启动（首次自动编译）；可在界面/命令行创建带盾牌图标的桌面与开始菜单快捷方式 |
| **特征库工具链** | 导入/导出（JSON + YARA）、校验、去重、白名单、统计、版本管理、热重载 |
| **YARA 支持** | 内置 YARA 子集解析器（无原生依赖）：文本/十六进制/正则字符串、`and`/`or`/`not`/括号、`all/any/N of them`、`($a*)`、`filesize` 比较 |
| **特征提取器** | 从任意样本自动生成 SHA-256 / 字符串 / PE 节区特征规则 |
| **公开测试样本** | EICAR 标准测试字符串（非病毒），用于验证检测链路

## 环境要求

- Windows 10 / 11
- [.NET 9 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)（界面为 `net9.0-windows`）

## 快速开始

### 最省事：双击 `run.bat`

```
run.bat              双击即启动图形界面（首次运行会自动编译）
run.bat --selftest   无界面自检
run.bat --install-shortcut   创建桌面 + 开始菜单快捷方式
```

命令行等价的 PowerShell 版本（`run.ps1`）支持更多开关：

```powershell
.\run.ps1              # 启动图形界面
.\run.ps1 -NoBuild     # 跳过构建检查，直接用现有产物启动（最快）
.\run.ps1 --selftest   # 自检
.\run.ps1 --benchmark --size-mb 200
```

> `run.bat` 会用 `-ExecutionPolicy Bypass` 调用 `run.ps1`，因此**不需要**修改系统执行策略。

### 桌面 / 开始菜单快捷方式

任选一种方式创建（不需要管理员权限）：

- 界面：「启动与防护」页签 →「快捷启动」→「创建桌面快捷方式」
- 命令行：`run.bat --install-shortcut`
- 直接运行：`AvFramework.App.exe --install-shortcut`

之后**双击桌面图标即可启动**，无需打开项目文件夹或命令行。图标为内置盾牌图标（exe 已嵌入多分辨率 ico）。

### 开发者命令

```powershell
# 1. 构建（0 警告 0 错误）
dotnet build AvFramework.sln -c Release

# 2. 运行单元测试（282 项）
dotnet test AvFramework.sln -c Release

# 3. 无界面自检：生成演示样本 → 扫描 → 隔离 → 还原 → 删除 → 实时监听
#    + 启发式评分 / 通知合并 / 云查杀降级检查，结果写入 selftest-report.txt
src\AvFramework.App\bin\Release\net9.0-windows\AvFramework.App.exe --selftest

# 4. 打开图形界面
dotnet run --project src\AvFramework.App -c Release

# 5. 内存基准：生成 200MB 文件（标记在末尾）并测量扫描峰值内存
src\AvFramework.App\bin\Release\net9.0-windows\AvFramework.App.exe --benchmark --size-mb 200

# 6. 启发式评分（可加 --sensitivity Lenient|Balanced|Aggressive）
src\AvFramework.App\bin\Release\net9.0-windows\AvFramework.App.exe --heuristic "C:\Windows\System32"

# 7. 云端查证（需先在界面「增强防护」页填 API Key 并启用）
src\AvFramework.App\bin\Release\net9.0-windows\AvFramework.App.exe --cloud-check <文件路径|SHA-256>

# 8. 演示四种打扰级别下"6 条连续告警"的通知行为
src\AvFramework.App\bin\Release\net9.0-windows\AvFramework.App.exe --notify-sim

# 9. 检查脚本编码（.ps1 需 UTF-8 BOM、.bat 需纯 ASCII）
powershell -NoProfile -ExecutionPolicy Bypass -File tools\check-encoding.ps1
```

自检可指定输出位置与数据目录：

```powershell
AvFramework.App.exe --selftest --report D:\out\report.txt --data-dir D:\out\data
```

## 三项关键能力

### 1. 自动防护

实时防护监听目录，**发现威胁后默认自动隔离**（`settings.json` 的 `AutoQuarantine`，界面「启动与防护」页签可关闭）。
被隔离的文件会记入 `_quarantined` 集合，避免隔离动作本身再次触发文件事件造成循环。

程序常驻托盘：点窗口的 **X 不会退出**，而是最小化到托盘继续防护；真正退出请用托盘菜单「退出」。

### 2. 低内存占用

扫描与实时分析都使用 **`StreamingSignatureMatcher`**：按 64KB 分块读取，块之间保留 `最长模式长度-1` 字节重叠，
因此**跨块边界的模式也能命中**；SHA-256 在同一遍读取中增量计算，不二次读盘。

内存占用与文件大小**无关**，实测（同一台机器）：

| 场景 | 峰值工作集 |
| --- | --- |
| 旧实现（`File.ReadAllBytes`）扫描 200MB 文件 | **223 MB** |
| 新实现（流式分块）扫描 200MB 文件 | **28 MB**（增量约 12 MB） |

实时防护另有 `MaxConcurrentAnalyzes`（默认 `CPU/2`，1–4）限制并发分析数，防抖字典有上限并定期清理，
内存不会随运行时间增长。

> 说明：正则规则无法在二进制流上安全跨块匹配，仅对 ≤8MB 的文件启用（`MaxRegexFileSize`）。

### 3. 开机自启

| 方式 | 实现 | 权限 | 特点 |
| --- | --- | --- | --- |
| 当前用户 | `HKCU\...\Run` 键 | **无需管理员** | 登录后启动，不弹 UAC；无法提权 |
| 计划任务 | `schtasks /SC ONLOGON /RL HIGHEST` | **需要管理员** | 最高权限运行，可监控更多目录 |

在「启动与防护」页签切换并点「应用设置」即可。启用一种方式会自动清理另一种，避免出现两个实例。
自启时附加 `--autostart`，程序**安静启动**：不显示主窗口，直接驻留托盘并开启实时防护。

## 特征库工具链

> ⚠️ **重要：本项目不含真实病毒特征。** 内置规则只有演示标记与 EICAR 公开测试字符串。
> 详见文末「关于“病毒库”的说明」。

### 命令行

```powershell
$exe = "src\AvFramework.App\bin\Release\net9.0-windows\AvFramework.App.exe"

& $exe --db-stats                      # 统计（版本/类型/级别/来源/白名单）
& $exe --db-list                       # 列出全部规则
& $exe --db-import rules.yar           # 导入 YARA 规则（或 .json）
& $exe --db-export out.yar             # 导出（.yar 导出 YARA 规则集，.json 导出全部）
& $exe --db-whitelist C:\build         # 加白名单（排除误报，支持目录）
& $exe --db-unwhitelist C:\build       # 移除白名单
& $exe --extract sample.dll            # 预览特征提取结果（不写库）
& $exe --extract-import sample.dll     # 提取并写入特征库
& $exe --eicar-test                    # 用 EICAR 验证检测链路
```

### 界面
「特征库」页签提供：重新加载、导入规则、导出 JSON/YARA、打开特征库目录，
并显示版本号、按类型/级别/来源的统计，以及规则的来源与标签列。

### YARA 支持范围

自研子集解析器（避免 `dnYara`/`YaraSharp` 这类需要额外原生 `yara.dll` 的依赖）：

| 支持 | 不支持（遇到时保守返回“不匹配”并给出警告，绝不误报） |
| --- | --- |
| `strings:` 文本 / 十六进制（含 `??` 通配）/ 正则 | `import "pe"` 等模块 |
| 修饰符 `nocase` / `wide` / `ascii` / `fullword` | 十六进制跳转 `[n-m]` |
| `condition:` `$a`、`not`、`and`（优先于 `or`）、括号 | `for` 循环、字符串偏移运算 |
| `all/any/N of them`、`all/any of ($a*)` | 正则高级语法、`of` 复合条件 |
| `filesize > <<= >= ==`（含 KB/MB/GB） | |

### 特征提取器

从样本自动生成规则：
- **SHA-256 整文件哈希**（零误报，但只能精确命中同一文件）
- **可打印字符串**（已过滤编译器/运行时噪音：`k__BackingField`、`g__`、类型名、构建路径等）
- **PE 节区信息**（位数、机器类型、节区名、时间戳）

**请只对你拥有或有权处理的文件使用。**

## 安全护栏（自动隔离）

内置的是**演示特征库**，因此自动隔离**默认只允许在“受控目录”内生效**
（默认 `<数据目录>\demo`）。监控真实目录（下载/文档/缓存）时，命中只会**告警、不隔离**，
界面会明确提示。这样即使规则命中用户真实文件，也不会把它移走。

> 修改 `settings.json` 的 `AutoQuarantineOnlyInDemoDirs: false` 可解除限制——
> 但用演示规则对真实目录自动隔离**会误伤你的文件**，不建议。

## 增强防护：启发式 + 云查杀 + 安静模式

这一块回答的是一个常见诉求：**既想要“360 那种查得宽”，又想要“火绒那种不烦人”**。

先把边界说清楚（不吹）：

| 想要的能力 | 本项目怎么做 | 做不到 / 不做的原因 |
| --- | --- | --- |
| 大病毒库 | 631 条社区 YARA 规则 + 可无限扩展的导入工具链 | 库的规模靠数据积累，不是代码能补的 |
| 云查杀 | SHA-256 查询 VirusTotal / MalwareBazaar，多引擎共识 | **360 没有公开云查杀 API**。VT 聚合的引擎里**包含 360**，所以这是"拿到 360 判定结果"的唯一合法途径，而不是自建一个假 360 引擎 |
| QVM 启发式 | 可解释的规则加权评分（PE 结构 + 危险导入组合 + 脚本混淆） | **没有训练模型**。真 QVM 是 ML，本项目只做能复核的规则评分，不冒充 |
| 主动防御（写前拦截） | 用户态只能"写入后发现" | **需要内核 minifilter 驱动 + EV 签名**。不签名驱动装不进 x64 内核，写了也会蓝屏，所以这里明确不做 |
| 安静 | 通知合并 / 限频 / 免打扰 / 默认只告警不处置 | 这一半可以完整做到 |

### 三层分析器

```
签名匹配（YARA 子集，确定性命中）
   └─ 未命中 → 启发式评分（结构可疑度，默认只告警）
        └─ 仍未定论 → 云查杀（哈希查证，默认关闭）
```

三者都实现 `IFileAnalyzer`，由 `AvFrameworkServices` 装进同一条链，扫描与实时防护共用。

### 启发式评分（`--heuristic`）

评分 0-100，**每一项都给出证据**，默认阈值 55（可切宽松 72 / 严格 42）：

| 类别 | 指标示例 |
| --- | --- |
| PE 结构 | 节区熵 ≥ 7.2、可写且可执行段、已知加壳器节区名、入口点不在代码段、尾部附加数据、内嵌第二个 PE |
| 危险导入组合 | 进程注入（VirtualAllocEx + WriteProcessMemory + CreateRemoteThread）、下载并执行、键盘记录/截屏、令牌提权、反调试、加密+批量遍历文件 |
| 脚本家族 | PowerShell（`-enc`、IEX、DownloadString、隐藏窗口、持久化）、VBS（WScript.Shell + XMLHTTP + ADODB.Stream）、批处理（certutil/bitsadmin/mshta、删卷影） |
| 文件名 | 双扩展名伪装（`invoice.pdf.exe`）、Unicode 双向覆盖符（U+202E） |

**安全默认**：启发式结论 `AutoQuarantineAllowed = false`，实时防护只告警、不自动移走文件。
要让它自动处置必须在「增强防护」页显式勾选（会二次确认风险）。

**误报控制（实测）**：

- `C:\Windows\System32` 抽样 200 个系统文件：**0 个越阈值**
- 真实 Electron 应用（Trae CN）200 个文件：**0 个越阈值**
  （期间修掉一个真实误报：3.9MB 压缩包 `main.js` 因 `…iex(`、`downloadstring` 字符串巧合被误判 61 分
  → 现在 **JS 家族不做字符级评分**，交给特征库，理由见下）
- 混淆 PowerShell 释放器样本：86/100，命中 5 项证据

> **JS 为什么不评分**：压缩后的 JS 单行可达几十万字符，`iex(`、`downloadstring` 必然作为普通标识符出现，
> 字符级启发式在这个文件类型上误报率不可接受。宁可少报，不用噪音把用户逼去关防护。

### 云查杀（`--cloud-check`，默认关闭）

- **只发 SHA-256**：文件内容、文件名、路径都不外发；文档类扩展名默认不参与查证
- **多引擎共识**：默认「≥3 个引擎判黑 且 ≥8 个引擎参与」才判恶意；**≥5 个引擎**才允许自动隔离
- **本地缓存与限流**：缓存 7 天（未知样本 6 小时），每分钟最多 20 次查询，保护第三方配额
- **失败不阻断**：断网 / 没 Key / 被限流只会返回"不可用"，本地两层照常工作
- 两个服务商都需要自备 Key（VirusTotal 免费档即可，MalwareBazaar 需 abuse.ch Auth-Key）；
  Key 明文存在本机 `settings.json` 中，UI 里已提示

### 安静模式

| 打扰级别 | 行为 |
| --- | --- |
| 静默 | 不弹任何通知，只写列表与日志 |
| 安静（默认） | 8 秒窗口内合并成一条摘要；每小时最多 4 条；全屏游戏/演示/锁屏时延后到退出后再提示 |
| 普通 | 高危立即弹，其余合并 |
| 详细 | 逐条立即弹，不受每小时上限（排障用） |

免打扰判断走 Windows 官方 `SHQueryUserNotificationState`（系统 toast 判断全屏用的也是它），
不注入钩子、不读注册表。通知层与 UI 解耦，可单测（`--notify-sim` 可看四种级别的行为差异）。

## 项目结构

```
AvFramework.sln
run.bat / run.ps1              一键启动（自动判断是否需要构建）
src/
  AvFramework.Core/            类库（net9.0-windows，无 UI 依赖，可独立复用/测试）
    Models/                    ScanRequest/ScanResult/Detection/ScanError、规则、隔离项、日志
    Scanning/                  IScanEngine + ScanEngine、IFileAnalyzer + SignatureFileAnalyzer
    Signatures/                ISignatureStore + JsonSignatureStore、SignatureMatcher
                               StreamingSignatureMatcher（流式分块匹配）、示例特征库
    Heuristics/                HeuristicScanner（PE/导入/脚本家族评分）、HeuristicAnalyzer
    Cloud/                     ICloudReputationProvider、VirusTotal / MalwareBazaar、
                               CloudReputationService（共识+缓存+限流）、CloudFileAnalyzer
    Notifications/             NotificationCenter（合并/限频/免打扰）、FocusState（全屏检测）
    Quarantine/                IQuarantineService + QuarantineService
    RealTime/                  IRealTimeProtection + FileSystemWatcherRealTimeProtection、RealTimeSettings
    Settings/                  AppSettings/AppSettingsStore、AutoStartManager（开机自启）
                               ShortcutManager（桌面/开始菜单快捷方式）
    Logging/                   IAppLogger + FileAppLogger
    AvFrameworkPaths.cs        数据目录布局
    AvFrameworkServices.cs     组合根（唯一的装配入口）
  AvFramework.App/             WPF 界面（net9.0-windows）
    Assets/app.ico             应用图标（多分辨率，含 16px）
    MainWindow.xaml(.cs)       七个页签 + 托盘
    SelfTest.cs                无界面自检
    Benchmark.cs               内存/性能基准
    ShortcutTargets.cs         解析快捷方式应指向的目标
tests/
  AvFramework.Core.Tests/      xUnit 测试（282 项）
tools/
  make-icon.py                 生成 app.ico
  check-encoding.ps1           校验 .ps1(BOM) 与 .bat(ASCII) 编码
  check-syntax.ps1             校验 run.ps1 语法
```

**分层原则**：界面与自检都只通过 `AvFrameworkServices.CreateDefault()` 拿到服务，
所有能力都以接口暴露，便于替换实现（例如换 SQLite 特征库、换内核级驱动做实时防护）。

> ⚠️ **脚本编码约定**：Windows PowerShell 5.1 在没有 BOM 时按系统 ANSI（中文环境为 GBK）读取 `.ps1`，
> 含中文的脚本会**直接解析失败**；`.bat` 中的非 ASCII 文本也会因 OEM 代码页被拆行。
> 因此：**`.ps1` 必须保存为 UTF-8 with BOM，`.bat` 只写 ASCII**。
> 修改脚本后请运行 `tools\check-encoding.ps1` 自检。

## 扩展点

| 想做的事 | 怎么做 |
| --- | --- |
| 换特征库存储 | 实现 `ISignatureStore`，在 `AvFrameworkServices` 里替换 |
| 加检测能力（启发式 / 云查杀） | 实现 `IFileAnalyzer`，注册进 `AvFrameworkServices.Analyzers`（现成实现见 `Heuristics/`、`Cloud/`） |
| 接新的云服务商 | 实现 `ICloudReputationProvider`，在 `AvFrameworkServices.CreateCloudProviders` 里注册 |
| 换通知策略 | 改 `NotificationCenter` / `NotificationOptions`，或用 `IFocusStateProvider` 换免打扰判定 |
| 换日志落库 | 实现 `IAppLogger` |
| 内核级实时拦截 | 实现 `IRealTimeProtection`（minifilter 驱动），上层事件模型不变 |

## 数据目录

默认 `%LOCALAPPDATA%\AvFrameworkDemo`：

```
signatures.json      特征库（首次运行从内置示例写出，可自行编辑）
settings.json        应用配置（自动隔离、开机自启方式、启动时开启防护、并发上限）
quarantine/          隔离副本（*.qtn）与 index.json
logs/                scan.log / quarantine.log / realtime.log / system.log
```

## 已知限制 / 安全说明

- **无真实病毒库**：演示规则仅用于验证流程。
- **没有主动防御（写前拦截）**：需要内核 minifilter 驱动与 EV 签名，本项目**有意不实现**——
  未签名驱动在 x64 Windows 上无法加载，强行实现只会蓝屏。实时防护只能在写入**之后**发现。
- **没有 360 私有云 / QVM 模型**：云查杀是借 VirusTotal 的多引擎共识（其中含 360 引擎的判定），
  启发式是可解释的规则评分而不是机器学习模型。这两点在 README 里反复写明，避免误解。
- **启发式默认不自动处置**：评分是统计判断，只会告警；允许自动隔离需要显式开启。
- **云查杀默认关闭**：涉及把文件哈希发往外部服务，必须由用户显式开启并自备 API Key。
- **JS 脚本不做启发式评分**：压缩包误报率不可接受，该类型交给特征库。
- **隔离区混淆是演示级**：仅做 XOR 混淆，生产环境应使用 DPAPI/证书加密并做完整性校验。
- **实时防护为纯用户态**：`FileSystemWatcher` 只能在写入**之后**发现威胁，无法阻断写入；
  真正“写到磁盘前拦截”需要文件系统微过滤驱动（minifilter）。
- **自动隔离是可逆的保守策略**：误报时可在「隔离区」页签还原原文件。
- **计划任务自启需要管理员**：非管理员点击会被拒绝并提示改用「当前用户」方式，不会静默失败。
- **全盘扫描**会遍历所有固定磁盘，耗时很长，且同样会受权限限制。
- **扫描范围不完整会显式提示**：无法访问的目录会写入日志并在界面弹窗列出（见下）。
- **正则规则仅对 ≤8MB 文件生效**：流式匹配无法安全地在二进制流上跨块执行正则。

## 关于“病毒库”的说明

本项目**没有、也不会**内置真实恶意软件的哈希库。原因：

- 真实病毒特征库的价值全部来自真实样本，而我无法验证它们的使用场景；
- 分发真实恶意样本或其指纹有实际风险。

**实际提供的是**：一个完整、好用、可扩展的**特征库工具链**——
你可以用自己的规则、内部样本或公开规则集（如社区 YARA 规则）填充它。
EICAR 这类**公开测试样本**足以验证“检测链路真的在工作”。

这正是行业里“引擎/框架”与“病毒库内容”分工的做法：框架负责能力，库负责数据。

### 当前特征库内容（631 条）

库已用**公开社区规则**填充，全部来自 [Yara-Rules/rules](https://github.com/Yara-Rules/rules)：

| 类别 | 内容 | 是否入库 |
| --- | --- | --- |
| `webshells` | 已知 webshell 特征（China Chopper、Laudanum、THOR 等） | ✅ |
| `cve_rules` | 已知漏洞利用特征（CVE-2017-11882、CVE-2018-4878 等） | ✅ |
| `crypto` | 加密算法常量（AES/Salsa20/SipHash…） | ❌ **能力特征**，任何用加密的程序都会命中 |
| `antidebug_antivm` | 反调试 API 名称 | ❌ **能力特征**，系统 DLL 必然误报 |

**为什么剔除后两类**：它们描述的是"程序具备某种能力"，而不是"文件是恶意的"。
实测 `antidebug` 规则仅凭字符串 `QueryInformationProcess` 就会把 `kernel32.dll` 判为威胁——
这类规则用作病毒库只会制造噪音。

**校准结果**（可作为验收基线；独立复核报告见 [独立误报复核报告](fp-verification-report.md)）：

| 检查 | 结果 |
| --- | --- |
| 12 个微软签名 System32 文件（kernel32/kernelbase/ntdll/user32/advapi32/shell32/ole32/gdi32/msvcrt/wininet/urlmon/crypt32） | **0 误报**，总耗时 27.7 秒 |
| 25 个系统 DLL 一次性目录扫描 | **0 误报**，7.95 秒 |
| 真实 China Chopper 载荷 `<?php @eval($_POST['password']);?>` | **检出**（`webshell_ChinaChopper_php`） |
| Laudanum `shell.asp`、`12302.jsp`、caidao `ice.asp` 真实特征变体 | **全部检出** |
| 良性 `benign.php/.asp/.jsp` | **不误报** |
| EICAR 测试样本 | **检出** |

校准中清除了 1 条自身就带误报的规则 `MSIETabularActivex`（CVE-2010-0805）：
它把通用词 `"true"` 当作独立特征，导致 6/25 个系统 DLL 被误判。

### 重新获取并更新规则

规则集不随仓库分发（避免体积膨胀与来源变动），按需下载后导入即可：

```powershell
# 导入单个规则文件或整个目录下的 .yar
AvFramework.App.exe --db-import path\to\rules.yar
AvFramework.App.exe --db-stats          # 查看统计
AvFramework.App.exe --scan <文件或目录>  # 用当前库扫描，验证检出/误报
AvFramework.App.exe --db-remove <规则ID> # 移除单条规则
AvFramework.App.exe --db-remove-source <来源子串>  # 按来源批量移除
```

## 相对初版的修复

### `--scan` 命令行参数从未生效（诊断陷阱）

`DictionaryTool` 里实现了 `--scan`，但 `App.OnStartup` 的参数分发**没有把它接进去**，
于是 `--scan` 落到默认的 GUI 分支——命令行调用会弹出一个窗口并"挂住"。

这个 bug 极具误导性：我因此把"GUI 挂住"误判为"扫描性能问题"，并基于错误前提改了正则阈值。
修复后才测出真实性能（单文件约 1.5–3 秒，25 个大 DLL 约 7 秒）。

**教训**：命令行入口必须有测试或至少一次端到端冒烟验证，否则"实现了但没接上"很难发现。

### YARA 规则每个文件都重新编译（真实性能缺陷）

`CompiledYaraRule.Compile` 在 `MatchFile` 内按文件调用，803 条规则**每扫一个文件就重新解析一遍**
（含构造 971 个正则对象），实测单文件 14.5 秒。

修复：进程级编译缓存 + 并行编译，并把**可变命中状态**拆到 `YaraMatchSession`，
避免缓存实例在多文件/并发间互相污染。单文件降至约 1.9 秒，之后近乎为 0。

### `fullword` 修饰符用 `\b` 近似，导致大量漏检与误报

`\b`（单词边界）与 YARA 的 fullword 语义（"前后都不是字母数字"）不等价：

- 首尾是**标点**的签名（webshell 规则的典型形态，如 `"<?php"`、`"eval("`）**永远不命中**；
- 后接字母时反而可能命中（误报）。

修复：改用 `(?<![A-Za-z0-9])…(?![A-Za-z0-9])`，并**补上正则字符串的 fullword**——
此前该修饰符被完全忽略，正是 `gdi32.dll` 被 `/[0-9a-fA-F]{20}/` 在长十六进制串中间截取而误报的根因。

### YARA 不支持构造被静默入库（最危险的失败模式）

条件求值器遇到不认识的语法会"保守返回 false"，于是规则**导入成功但永远不命中**——
库里显示有几百条规则，实际大量失效，且没有任何提示。

修复：导入期显式识别并**拒绝**这些构造，并在报告中给出原因：
十六进制跳转 `[n-m]`、交替 `(A|B)`、半字节通配 `9?`、`xor`、十六进制 fullword、
`pe.*` 等模块引用、`uint16()`/`entrypoint`、`@a`/`#a`、`$a at`、`for` 循环。

## 相对初版的修复（早期）


### 自动防护曾误隔离真实文件（严重）

实测中曾出现：自动防护在**用户真实目录**（含网易云音乐缓存、本项目构建产物）运行，
把命中演示标记的 `.dll` **自动隔离**，且因监控范围过大导致分析队列被撑满。

根因与修复：
- **根因**：`AutoQuarantine` 默认开启 + 监控目录默认取 `Downloads`/`Documents` + 无范围限制。
- **修复**：
  1. 新增 `RealTimeSettings.AutoQuarantineOnlyInAllowedRoots`（默认 `true`），
     自动隔离只允许在受控目录内生效，其他位置仅告警；
  2. 默认受控目录为 `<数据目录>\demo`，**绝不包含用户主目录**；
  3. 界面默认监控目录改为该 demo 目录，并用外（真实）目录启动时自动降级为仅告警；
  4. 新增 `AutoQuarantineSafetyTests`（10 项）锁定该行为，含“相似前缀不被误判”等边界。
- 受影响文件已还原，详见提交说明。

### `filesize == N` 永远不成立

条件分词把 `==` 拆成了两个 `=`，导致等值比较恒为 `false`。已修正双字符比较符（`<=`/`>=`/`==`）识别。

### YARA 十六进制通配 `??` 从不生效

含 `??` 的十六进制串被登记为字面字节模式，而字面匹配无法处理通配，
导致这类规则**永远不命中**。修复：通配十六进制改用正则匹配，并纳入“需要完整文本”路径。

### PE 位数判定错误

可选头魔数偏移少算了 COFF 头里的位置，导致 32/64 位判断不可靠。已按
`PE 签名(4) + COFF 头(20)` 计算，并用真实 `kernel32.dll` 做了回归测试。

### 特征提取混入编译器噪音

初版把 `<X>k__BackingField`、`g__` 局部函数名、类型全名、构建绝对路径都当成了特征，
这些跨构建都会变、毫无区分度。已加入过滤并有回归测试。

### 特征库页签工具栏重叠

按钮与统计文本挤在同一行互相覆盖，已改为两行布局。

### 启动脚本的中文乱码（脚本无法运行）

首版 `run.ps1` / `run.bat` 含中文，但都没处理编码，结果两个脚本**都无法运行**：

- `.ps1` 无 UTF-8 BOM，Windows PowerShell 5.1 按 GBK 读取，中文变乱码 →
  字符串终止符丢失 → `Array index expression is missing or not valid` 等解析错误；
- `.bat` 含中文注释，`cmd.exe` 按 OEM 代码页解析 → 中文行被当成命令执行 →
  `'xxx' is not recognized as an internal or external command`。

修复：`.ps1` 保存为 **UTF-8 with BOM**；`.bat` **改为纯 ASCII**（仅保留英文注释），
实际逻辑放在 `run.ps1` 中。并新增 `tools/check-encoding.ps1` 防止回归。

### 流式匹配的跨块偏移计算错误

首版流式匹配器在计算命中偏移时，把 `absoluteBase`（已读字节数）直接当作缓冲区起点对应的文件偏移，
忽略了缓冲区开头还保留着上一块的重叠区，导致**跨块命中的偏移偏大 `overlap` 字节**（实测 1024 → 1051）。
虽然不影响“是否命中”的判断，但会误导取证与界面展示。

修复：缓冲区起始偏移改为 `absoluteBase - carry`。回归测试为
`StreamingSignatureMatcherTests.Match_MarkerStraddlingChunkBoundary_IsStillFound`（+0/-1/+1 三种边界相对位置）
与 `Match_FilesLargerThanChunkCount_NoDuplicateOrMissedDetection`。

### 信号分析器曾写死 64MB 上限，导致“请求允许但偷偷跳过”

`SignatureFileAnalyzer` 自带 64MB 上限，而 `ScanRequest.MaxFileSizeBytes` 由调用方设置。
当请求上限被调大时，分析器仍按 64MB 跳过文件，造成**静默漏检**（实测 200MB 文件被跳过）。
现改为不设上限，由扫描请求统一控制。

### 枚举失败曾被静默吞掉（安全相关）

`ScanEngine` 原先用 `catch { onError(); }` 吞掉所有异常，只把 `Errors` 计数加一：
无权限目录里的文件会被**悄悄跳过**，`scan.log` 中不留任何痕迹，界面却显示“扫描完成”。
攻击者只需把恶意文件放到普通用户不可读的目录，即可绕过扫描而不被发现。

现已修复：

- 每次枚举失败都记录**具体路径 + 原因**到 `ScanResult.ErrorDetails`（新增 `ScanError` 类型）；
- 同时以 `ERROR` 级别写入 `scan.log`，扫描结束再补一条“扫描范围不完整”汇总；
- 新增 `ScanResult.IsComplete`（有失败路径或被打断即为 `false`）；
- 界面在有失败路径时弹窗列出受影响的路径，而不是笼统显示“完成”。

回归测试：`ScanEngineTests.MissingTargetFile_IsRecordedAsErrorNotSilentlyIgnored`、
`ScanEngineTests.MissingTargetDirectory_IsRecordedAsError`、
`EndToEndTests.EnumeratedFailures_AreAuditedToScanLog`。

> 注：`Move-Item` 恢复源文件可能造成**源文件比产物更旧**，使 MSBuild 增量构建误判“已是最新”。
> 遇到“改了却没生效”的诡异现象，请先 `dotnet build -c Release -t:Rebuild`。

## 版本历史

### v0.0.8（当前版本）

日常使用顺手化：

- **资源管理器右键菜单**「用 AV Framework 检查」：写 HKCU（免管理员），覆盖文件/目录/驱动器，可一键移除
- **拖放扫描**：把文件或文件夹拖进窗口即扫描
- **误报一键放行**：结果列表右键 → 加入白名单；另有「复制诊断信息」便于反馈
- **`--analyze` 深度分析**：类型识别（抓伪装扩展名）+ SHA-256 + 特征库命中 + 启发式逐项证据（可选云端）
- **自动检查更新**：启动时静默查 GitHub Releases（每天最多一次），有新版本才提示
- **修复**：被系统杀软阻止读取的文件（如 Defender 拦截含木马特征的 PHP）会让分析抛未处理异常，
  现在会返回「无法读取（可能被系统杀软拦截）」而不是崩溃
- **质量保障**：单元测试 262 → **282 项**

### v0.0.7

个人静默守护（回应"既想要 360 的强，又想要火绒的静"这一最初诉求）：

- **Guard/**：`GuardService` 累计扫描/威胁/隔离统计并按周期生成安全周报；`UsbDriveWatcher` 轮询可移动磁盘，插入即扫
- **分级处置**：只有签名命中 / 云端高置信共识允许自动隔离；启发式结论与 U 盘命中永远只告警
- **个人守护预设**：一键切换（静默通知、放开真实目录、监控下载目录与 U 盘、每周周报）
- **恶意哈希库**：`--db-import-bazaar` 从 MalwareBazaar 拉取 SHA-256 哈希（只取哈希，不下载样本）
- **修复**：首次启动并发写内置特征库可能崩溃（改为唯一临时文件 + 原子移动 + 重试）
- **质量保障**：单元测试 242 → **282 项**；自检新增 5 项守护检查

### v0.0.6

在 v0.0.5 的三层能力（签名 / 启发式 / 云）之上补齐"增强防护"，回答"360 的强 + 火绒的静"这一诉求：

- **启发式评分引擎**：可解释的 0-100 分规则加权（PE 结构 / 危险导入组合 / 脚本家族 / 文件名），
  默认只告警、不自动处置；JS 压缩包不做字符级评分以控制误报
- **云查杀**：`ICloudReputationProvider` 扩展点 + VirusTotal（含 360 引擎投票）/ MalwareBazaar，
  多引擎共识、本地缓存、每分钟限流、只发哈希；默认关闭
- **安静模式**：告警合并 + 每小时限频 + 全屏/演示免打扰；`--notify-sim` 可演示四种级别
- **分级隔离**：`Detection.AutoQuarantineAllowed` 让"确定性命中"才能自动处置，统计型判断只告警
- **界面**：新增「增强防护」页签（第七页）
- **质量保障**：单元测试 189 → **242 项**；自检新增 8 项增强引擎检查
- **实测误报基线**：System32 200 文件 0 误报、真实 Electron 应用 200 文件 0 误报、混淆脚本 86 分命中

### v0.0.5

首个公开版本。主要能力：

- **扫描引擎**：多线程、可中断、流式分块匹配（内存占用与文件大小无关）
- **特征库（631 条）**：社区 YARA 规则（webshell / CVE）+ EICAR 公开测试样本 + 演示规则
- **YARA 子集引擎**：文本 / 十六进制（含 `??`）/ 正则字符串，`and`/`or`/`not`/括号、
  `all|any|N of them`、`($a*)`、`filesize` 比较、`nocase`/`wide`/`fullword`
- **特征库工具链**：导入 / 导出（JSON + YARA）/ 校验 / 去重 / 白名单 / 统计 / 版本 / 热重载 / 删除
- **特征提取器**：从样本生成 SHA-256、字符串与 PE 特征
- **隔离区**：XOR 混淆存储、还原、永久删除
- **自动防护**：默认自动隔离，但**只在受控目录内生效**（防止误伤真实文件）
- **开机自启**：当前用户 Run 键（免管理员）或计划任务（需管理员）
- **快捷启动**：`run.bat` 一键启动、桌面/开始菜单快捷方式
- **质量保障**：189 项单元测试、无界面自检、内存基准、独立误报复核

已修复的关键缺陷见上文「相对初版的修复」，其中影响最大的三项是：
`--scan` 未接线、YARA 规则每文件重复编译、`fullword` 用 `\b` 近似导致的大面积漏检。

## 许可

开源免费、非商用演示用途。
