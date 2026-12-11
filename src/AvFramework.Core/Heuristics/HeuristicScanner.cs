using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AvFramework.Core.Heuristics;

/// <summary>
/// 启发式静态扫描器：用"可解释的规则加权"近似商业杀软的 QVM/启发式引擎。
///
/// 设计取舍（故意如此）：
/// 1. **不是机器学习**。真正的 QVM 是训练出来的模型，本项目不假装有它；
///    这里给出的是可复核的规则评分——每个分数都能对应到具体结构证据。
/// 2. **只读采样**。默认只读文件头 2MB + 尾部 1MB（脚本类读全文，上限 4MB），
///    内存占用与文件大小无关，符合本项目"低内存"的定位。
/// 3. **宁可少报**。权重设计上，单一可疑特征（例如"节区高熵"）不足以越过阈值，
///    必须多项恶意结构叠加才会判定可疑，以压低对正常加壳软件/安装包的误报。
/// </summary>
public static class HeuristicScanner
{
    /// <summary>文件头采样上限。</summary>
    public const int HeadSampleBytes = 2 * 1024 * 1024;

    /// <summary>文件尾采样上限（用于发现追加数据/overlay 载荷）。</summary>
    public const int TailSampleBytes = 1 * 1024 * 1024;

    /// <summary>脚本类文件全文读取上限。</summary>
    public const long MaxScriptScanBytes = 4 * 1024 * 1024;

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
        ".bat", ".cmd", ".mjs", ".cjs"
    };

    /// <summary>脚本家族。不同家族的可疑写法完全不同，混用一套关键词必然误报。</summary>
    private enum ScriptFamily
    {
        None,
        PowerShell,
        VisualBasic,
        Shell,
        JavaScript
    }

    private static ScriptFamily GetFamily(string filePath) => Path.GetExtension(filePath).ToLowerInvariant() switch
    {
        ".ps1" or ".psm1" or ".psd1" => ScriptFamily.PowerShell,
        ".vbs" or ".vbe" or ".wsf" or ".wsh" or ".hta" => ScriptFamily.VisualBasic,
        ".bat" or ".cmd" => ScriptFamily.Shell,
        ".js" or ".jse" or ".mjs" or ".cjs" => ScriptFamily.JavaScript,
        _ => ScriptFamily.None
    };

    /// <summary>该扩展名是否按"脚本"分析（脚本混淆类特征只对脚本判定，避免文本文件误报）。</summary>
    public static bool IsScriptExtension(string filePath) =>
        ScriptExtensions.Contains(Path.GetExtension(filePath));

    /// <summary>
    /// 是否值得做脚本混淆分析。
    ///
    /// **JavaScript 被排除**：压缩后的 JS 包（Electron 主进程、前端 bundle）动辄单行几十万字符，
    /// 且必然出现 "iex("、"downloadstring" 这类作为普通标识符/字符串的片段
    /// （实测：Trae CN 的 3.9MB main.js 因此被误判 61 分）。对 JS 做字符级启发式，
    /// 误报率不可接受，因此这块交给特征库（YARA/文本规则）而不是评分引擎。
    /// </summary>
    public static bool IsScoredScript(string filePath) =>
        GetFamily(filePath) is ScriptFamily.PowerShell or ScriptFamily.VisualBasic or ScriptFamily.Shell;

    private static readonly string[] DocumentExtensions =
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv",
        ".zip", ".rar", ".7z", ".iso", ".img", ".apk", ".msi", ".jar"
    };

    private static readonly string[] ExecutableExtensions = { ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs" };

    /// <summary>分析单个文件，返回可解释的评分结论。</summary>
    public static HeuristicVerdict AnalyzeFile(
        string filePath,
        HeuristicOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new HeuristicOptions();
        var indicators = new List<HeuristicIndicator>();

        // 文件名层面的启发式：不依赖读文件，先做（成本为零）。
        AnalyzeFileName(filePath, indicators);

        Sample sample;
        try
        {
            sample = ReadSample(filePath, options, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // 读不到内容就只回报文件名结论，不把 I/O 失败当成"可疑"。
            return BuildVerdict(filePath, "Unknown", "", 0, indicators, options);
        }

        var fileType = "Binary";
        var family = GetFamily(filePath);

        if (sample.IsPe)
        {
            fileType = "PE";
            AnalyzePe(sample, indicators);
        }
        else if (family != ScriptFamily.None)
        {
            fileType = "Script";
        }
        else if (sample.IsText)
        {
            fileType = "Text";
        }

        // 脚本混淆特征只对"有明确语法的脚本家族"生效：
        // 普通文本里出现 "iex(" 不代表恶意；压缩 JS 里更是必然出现，见 IsScoredScript 的说明。
        if (family is ScriptFamily.PowerShell or ScriptFamily.VisualBasic or ScriptFamily.Shell)
        {
            AnalyzeScript(sample, family, indicators);
        }

        return BuildVerdict(filePath, fileType, sample.Sha256, sample.Length, indicators, options);
    }

    // ---------------- 名称启发式 ----------------

    private static void AnalyzeFileName(string filePath, List<HeuristicIndicator> list)
    {
        var name = Path.GetFileName(filePath);
        if (string.IsNullOrEmpty(name))
        {
            return;
        }

        // 双扩展名：invoice.pdf.exe —— 用文档扩展名伪装成可执行文件。
        var ext = Path.GetExtension(name);
        if (ExecutableExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
        {
            var stem = Path.GetFileNameWithoutExtension(name);
            var innerExt = Path.GetExtension(stem);
            if (!string.IsNullOrEmpty(innerExt) &&
                DocumentExtensions.Contains(innerExt, StringComparer.OrdinalIgnoreCase))
            {
                Add(list, "NAME_DOUBLE_EXTENSION", "双扩展名伪装（文档名 + 可执行扩展名）",
                    $"{Path.GetFileName(filePath)}", 14);
            }
        }

        // Unicode 从右到左覆盖符：会把 "exe.txt" 显示成 "txt.exe"。
        if (name.Contains('\u202E') || name.Contains('\u202D'))
        {
            Add(list, "NAME_BIDI_OVERRIDE", "文件名含双向文本覆盖符（伪装扩展名）", "U+202E/U+202D", 20);
        }
    }

    // ---------------- PE 结构启发式 ----------------

    private static void AnalyzePe(Sample sample, List<HeuristicIndicator> list)
    {
        if (!PeLayout.TryParse(sample.Head, out var pe))
        {
            return;
        }

        AnalyzePeSections(sample, pe, list);
        AnalyzePeEntryPoint(pe, list);
        AnalyzePeOverlay(sample, pe, list);
        AnalyzePeEmbeddedPe(sample, list);

        var imports = ReadImportNames(sample.Head, pe);
        if (imports.Count == 0 && sample.Length > 64 * 1024)
        {
            Add(list, "PE_NO_IMPORTS", "PE 无导入表（非常规链接方式/可能被抽取）", "", 12);
        }

        AnalyzeImportBehaviors(imports, list);
    }

    private static void AnalyzePeSections(Sample sample, PeLayout pe, List<HeuristicIndicator> list)
    {
        var maxEntropy = 0.0;
        var maxEntropyName = "";
        var packerName = "";
        var wxSection = "";
        var wxCount = 0;

        foreach (var section in pe.Sections)
        {
            var lower = section.Name.ToLowerInvariant();

            if (PackerTokens.Any(t => lower.Contains(t)))
            {
                packerName = section.Name;
            }

            if (section.Executable && section.Writable)
            {
                wxCount++;
                wxSection = section.Name;
            }

            // .rsrc / .reloc 天然高熵或高压缩率，不参与加壳判定，避免误报。
            if (section.RawSize < 4096 || lower.StartsWith(".rsrc") || lower.StartsWith(".reloc"))
            {
                continue;
            }

            if ((long)section.RawOffset + section.RawSize > sample.Head.Length)
            {
                continue;
            }

            var entropy = Entropy(sample.Head, (int)section.RawOffset, (int)section.RawSize);
            if (entropy > maxEntropy)
            {
                maxEntropy = entropy;
                maxEntropyName = section.Name;
            }
        }

        if (!string.IsNullOrEmpty(packerName))
        {
            Add(list, "PE_PACKER_SECTION_NAME", "已知加壳器节区名", $"节区 {packerName}", 30);
        }

        if (maxEntropy >= 7.2)
        {
            Add(list, "PE_HIGH_ENTROPY_SECTION", "节区熵值异常高（加壳/加密载荷）",
                $"{maxEntropyName} 熵 {maxEntropy:F2}", 20);
        }

        if (wxCount > 0)
        {
            Add(list, "PE_WRITABLE_EXECUTABLE_SECTION", "存在可写且可执行节区（自修改代码）",
                $"节区 {wxSection}", 18);
        }
    }

    private static readonly string[] PackerTokens =
    {
        "upx", "aspack", "mpress", "themida", "enigma", "pecompact", "petite", ".vmp", "packed", "fsg"
    };

    private static void AnalyzePeEntryPoint(PeLayout pe, List<HeuristicIndicator> list)
    {
        if (pe.Sections.Count == 0 || pe.AddressOfEntryPoint == 0)
        {
            return;
        }

        foreach (var section in pe.Sections)
        {
            if (!section.Executable)
            {
                continue;
            }

            var end = (long)section.VirtualAddress + Math.Max(section.VirtualSize, section.RawSize);
            if (pe.AddressOfEntryPoint >= section.VirtualAddress && pe.AddressOfEntryPoint < end)
            {
                return;
            }
        }

        Add(list, "PE_ENTRY_OUTSIDE_CODE", "入口点不在任何可执行节区内（典型加壳/注入形态）",
            $"EP 0x{pe.AddressOfEntryPoint:X8}", 20);
    }

    private static void AnalyzePeOverlay(Sample sample, PeLayout pe, List<HeuristicIndicator> list)
    {
        if (pe.Sections.Count == 0)
        {
            return;
        }

        long end = 0;
        foreach (var section in pe.Sections)
        {
            end = Math.Max(end, (long)section.RawOffset + section.RawSize);
        }

        var overlay = sample.Length - end;
        if (overlay > 100 * 1024 && overlay * 4 > sample.Length)
        {
            Add(list, "PE_LARGE_OVERLAY", "PE 尾部附加数据占比过高（可能夹带载荷）",
                $"附加 {overlay / 1024} KB / 总计 {sample.Length / 1024} KB", 10);
        }
    }

    private static void AnalyzePeEmbeddedPe(Sample sample, List<HeuristicIndicator> list)
    {
        // 在文件头中查找第二个完整的 PE 头：释放器/捆绑器的常见形态。
        var limit = Math.Min(sample.Head.Length - 0x40, 1024 * 1024);
        for (var offset = 0x200; offset < limit; offset++)
        {
            if (sample.Head[offset] != 'M' || sample.Head[offset + 1] != 'Z')
            {
                continue;
            }

            var peOffset = BinaryPrimitives.ReadInt32LittleEndian(sample.Head.AsSpan(offset + 0x3C));
            var peHeader = offset + peOffset;
            if (peOffset <= 0 || peHeader < 0 || peHeader + 4 >= sample.Head.Length)
            {
                continue;
            }

            if (sample.Head[peHeader] == 'P' && sample.Head[peHeader + 1] == 'E' &&
                sample.Head[peHeader + 2] == 0 && sample.Head[peHeader + 3] == 0)
            {
                Add(list, "PE_EMBEDDED_PE", "文件内嵌第二个 PE 文件（释放器/捆绑器形态）",
                    $"偏移 0x{offset:X}", 14);
                return;
            }
        }
    }

    // ---------------- 危险导入组合 ----------------

    private static void AnalyzeImportBehaviors(HashSet<string> api, List<HeuristicIndicator> list)
    {
        if (api.Count == 0)
        {
            return;
        }

        // 进程注入：分配远端内存 + 写入 + 执行。单看任何一个都是正常 API，三者同现才是注入。
        if (Has(api, "virtualallocex", "ntallocatevirtualmemory") &&
            Has(api, "writeprocessmemory") &&
            Has(api, "createremotethread", "ntcreatethreadex", "setthreadcontext", "queueuserapc", "ntunmapviewofsection"))
        {
            Add(list, "API_PROCESS_INJECTION", "危险导入组合：进程注入", "VirtualAllocEx+WriteProcessMemory+CreateRemoteThread", 22);
        }

        // 下载并执行。
        if (Has(api, "urldownloadtofilea", "urldownloadtofilew", "urlmon", "winhttpreaddata", "internetreadfile", "urldownloadtocachefilea") &&
            Has(api, "shellexecutea", "shellexecutew", "shellexecuteexa", "winexec", "createprocessa", "createprocessw"))
        {
            Add(list, "API_DOWNLOAD_AND_RUN", "危险导入组合：下载并执行", "URLDownloadToFile/WinHttp + ShellExecute/CreateProcess", 16);
        }

        // 键盘记录 / 屏幕截取。
        if (Has(api, "getasynckeystate", "getkeystate", "setwindowshookexa", "setwindowshookexw") &&
            Has(api, "bitblt", "getdc", "createdca", "createdcw", "getforegroundwindow"))
        {
            Add(list, "API_KEYLOG_OR_SCREEN", "危险导入组合：键盘记录/屏幕截取", "GetAsyncKeyState/SetWindowsHookEx + BitBlt/GetDC", 14);
        }

        // 提权。
        if (Has(api, "adjusttokenprivileges") &&
            Has(api, "lookupprivilegevaluea", "lookupprivilegevaluew") &&
            Has(api, "openprocesstoken"))
        {
            Add(list, "API_PRIVILEGE_ESCALATION", "危险导入组合：令牌提权", "AdjustTokenPrivileges+LookupPrivilegeValue+OpenProcessToken", 8);
        }

        // 反调试。
        if (Has(api, "isdebuggerpresent") &&
            Has(api, "checkremotedebuggerpresent", "ntqueryinformationprocess", "outputdebugstringa", "outputdebugstringw"))
        {
            Add(list, "API_ANTI_DEBUG", "危险导入组合：反调试", "IsDebuggerPresent+CheckRemoteDebuggerPresent/NtQueryInformationProcess", 8);
        }

        // 加密 + 批量遍历文件：勒索软件的典型能力组合。
        if (Has(api, "cryptencrypt", "cryptgenkey", "bcryptencrypt", "cryptacquirecontexta", "cryptacquirecontextw") &&
            Has(api, "findfirstfilea", "findfirstfilew", "findfirstfileexw", "findnextfilea", "findnextfilew"))
        {
            Add(list, "API_RANSOM_STYLE_CRYPTO", "危险导入组合：加密 + 批量遍历文件（勒索形态）",
                "CryptEncrypt/CryptGenKey + FindFirstFile", 14);
        }
    }

    private static bool Has(HashSet<string> api, params string[] names)
    {
        foreach (var name in names)
        {
            if (api.Contains(name))
            {
                return true;
            }
        }

        return false;
    }

    // ---------------- 脚本混淆启发式 ----------------

    private static void AnalyzeScript(Sample sample, ScriptFamily family, List<HeuristicIndicator> list)
    {
        var text = sample.TextBlob;
        if (text.Length == 0)
        {
            return;
        }

        switch (family)
        {
            case ScriptFamily.PowerShell:
                AnalyzePowerShell(text, list);
                break;
            case ScriptFamily.VisualBasic:
                AnalyzeVisualBasic(text, list);
                break;
            case ScriptFamily.Shell:
                AnalyzeShellScript(text, list);
                break;
        }

        // 三个家族通用的信号：超长编码块 / 超长单行（都属"自动生成/内嵌载荷"形态）。
        var base64Run = LongestBase64Run(text);
        if (base64Run >= 400)
        {
            Add(list, "SCRIPT_LONG_BASE64_BLOB", "脚本内含超长 Base64 数据块（内嵌载荷）",
                $"最长连续编码串 {base64Run} 字符", 15);
        }

        var longestLine = LongestLine(text);
        if (longestLine >= 3000)
        {
            Add(list, "SCRIPT_LONG_LINE", "脚本存在超长单行（自动生成/混淆特征）",
                $"最长行 {longestLine} 字符", 10);
        }
    }

    /// <summary>PowerShell 家族（.ps1/.psm1/.psd1）：以下写法在正常脚本里极少同时出现。</summary>
    private static void AnalyzePowerShell(string text, List<HeuristicIndicator> list)
    {
        // 注意：只认 -EncodedCommand 与 -enc 前缀。"-e " 这类短写误报率太高，不纳入判定。
        if (text.Contains("-encodedcommand") || text.Contains("-enc "))
        {
            Add(list, "SCRIPT_ENCODED_COMMAND", "脚本使用 Base64 编码命令（隐藏真实指令）", "-EncodedCommand", 22);
        }

        if (text.Contains("frombase64string") || (text.Contains("[convert]::") && text.Contains("base64")))
        {
            Add(list, "SCRIPT_BASE64_DECODE", "脚本在运行时解码 Base64", "FromBase64String", 18);
        }

        if (text.Contains("invoke-expression") || text.Contains("iex(") || text.Contains("iex ("))
        {
            Add(list, "SCRIPT_DYNAMIC_EXEC", "脚本动态执行字符串（混淆执行链）", "IEX", 18);
        }

        if (text.Contains("downloadstring") || text.Contains("downloadfile") ||
            text.Contains("invoke-webrequest") || text.Contains("start-bitstransfer") ||
            text.Contains("net.webclient") || text.Contains("winhttprequest"))
        {
            Add(list, "SCRIPT_DOWNLOAD", "脚本从网络下载内容", "DownloadString/WebClient", 18);
        }

        if (text.Contains("-windowstyle hidden") || text.Contains("-w hidden") ||
            (text.Contains("windowstyle") && text.Contains("hidden")))
        {
            Add(list, "SCRIPT_HIDDEN_WINDOW", "脚本以隐藏窗口方式运行", "-WindowStyle Hidden", 12);
        }

        if (text.Contains(@"currentversion\run") || (text.Contains("schtasks") && text.Contains("/create")) ||
            text.Contains("new-service") || (text.Contains("createitem") && text.Contains("startup")))
        {
            Add(list, "SCRIPT_PERSISTENCE", "脚本写入开机自启/计划任务（持久化）", "Run 键 / schtasks / New-Service", 16);
        }

        if (text.Contains("system.net.sockets.tcpclient") || text.Contains("system.net.sockets.socket") ||
            (text.Contains("net.sockets") && text.Contains("stream")))
        {
            Add(list, "SCRIPT_REVERSE_SHELL", "脚本建立 TCP 连接（反弹 shell 形态）", "TcpClient", 14);
        }
    }

    /// <summary>VBScript / WSF / HTA 家族：COM 对象组合是其能力来源。</summary>
    private static void AnalyzeVisualBasic(string text, List<HeuristicIndicator> list)
    {
        var hasShell = text.Contains("wscript.shell") || text.Contains("shell.application");

        if (hasShell && (text.Contains("createobject") || text.Contains("getobject")))
        {
            Add(list, "SCRIPT_COM_SHELL", "脚本调用 WScript.Shell/Shell.Application 执行命令", "CreateObject", 18);
        }

        if (text.Contains("msxml2.xmlhttp") || text.Contains("winhttp.winhttprequest") ||
            text.Contains("microsoft.xmlhttp"))
        {
            Add(list, "SCRIPT_DOWNLOAD", "脚本通过 XMLHTTP 下载内容", "MSXML2.XMLHTTP", 16);
        }

        if (text.Contains("adodb.stream"))
        {
            Add(list, "SCRIPT_BINARY_WRITER", "脚本用 ADODB.Stream 写二进制文件（落地载荷）", "ADODB.Stream", 14);
        }

        if (text.Contains(@"currentversion\run") ||
            (text.Contains("shell.run") && text.Contains("powershell")))
        {
            Add(list, "SCRIPT_PERSISTENCE", "脚本写入开机自启/启动其它程序（持久化）", "Run 键 / Shell.Run", 16);
        }
    }

    /// <summary>批处理家族（.bat/.cmd）：常见于"脚本释放器"。</summary>
    private static void AnalyzeShellScript(string text, List<HeuristicIndicator> list)
    {
        if (text.Contains("powershell") &&
            (text.Contains("-enc") || text.Contains("-encodedcommand") || text.Contains("bypass")))
        {
            Add(list, "SCRIPT_ENCODED_COMMAND", "批处理调用编码/绕过策略的 PowerShell", "powershell -enc/-Bypass", 22);
        }

        if (text.Contains("certutil") && (text.Contains("-decode") || text.Contains("-urlcache")))
        {
            Add(list, "SCRIPT_CERTUTIL_LOLBIN", "使用 certutil 解码/下载文件（系统工具滥用）", "certutil -decode/-urlcache", 18);
        }

        if (text.Contains("bitsadmin") || (text.Contains("mshta") && text.Contains("http")))
        {
            Add(list, "SCRIPT_LOLBIN_DOWNLOAD", "使用 bitsadmin/mshta 下载并执行（系统工具滥用）", "bitsadmin/mshta", 18);
        }

        if ((text.Contains("schtasks") && text.Contains("/create")) ||
            (text.Contains("reg add") && text.Contains(@"currentversion\run")))
        {
            Add(list, "SCRIPT_PERSISTENCE", "批处理写入开机自启/计划任务（持久化）", "schtasks / reg add Run", 16);
        }

        if (text.Contains("vssadmin") && text.Contains("delete") && text.Contains("shadow"))
        {
            Add(list, "SCRIPT_SHADOW_COPY_DELETE", "删除卷影副本（勒索软件前置行为）", "vssadmin delete shadows", 20);
        }
    }

    private static int LongestBase64Run(string text)
    {
        var best = 0;
        var current = 0;
        foreach (var c in text)
        {
            var isBase64 = c is >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=';
            if (isBase64)
            {
                current++;
                if (current > best)
                {
                    best = current;
                }
            }
            else
            {
                current = 0;
            }
        }

        return best;
    }

    private static int LongestLine(string text)
    {
        var best = 0;
        var current = 0;
        foreach (var c in text)
        {
            if (c == '\n')
            {
                if (current > best)
                {
                    best = current;
                }

                current = 0;
            }
            else if (c != '\r')
            {
                current++;
            }
        }

        return Math.Max(best, current);
    }

    // ---------------- 采样与工具 ----------------

    private sealed class Sample
    {
        public byte[] Head { get; init; } = Array.Empty<byte>();
        public long Length { get; init; }
        public string Sha256 { get; init; } = "";
        public bool IsText { get; init; }
        public string TextBlob { get; init; } = "";
        public bool IsPe => Head.Length >= 0x40 && Head[0] == 'M' && Head[1] == 'Z';
    }

    private static Sample ReadSample(string filePath, HeuristicOptions options, CancellationToken cancellationToken)
    {
        using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            128 * 1024,
            FileOptions.SequentialScan);

        var length = stream.Length;
        if (length == 0)
        {
            return new Sample { Length = 0, IsText = false };
        }

        var headLength = (int)Math.Min(Math.Min(length, options.MaxAnalyzedBytes), HeadSampleBytes);
        var head = new byte[headLength];
        stream.ReadExactly(head, 0, headLength);

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hasher.AppendData(head);

        var isScript = IsScoredScript(filePath);
        var wantFullText = isScript && length <= MaxScriptScanBytes;

        byte[]? rest = null;
        if (wantFullText && length > headLength)
        {
            // 小脚本读全文：混淆特征常出现在文件尾部。
            rest = new byte[length - headLength];
            stream.ReadExactly(rest, 0, rest.Length);
            hasher.AppendData(rest);
        }
        else
        {
            var buffer = ArrayPool<byte>.Shared.Rent(128 * 1024);
            try
            {
                var remaining = length - headLength;
                while (remaining > 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var want = (int)Math.Min(buffer.Length, remaining);
                    var read = stream.Read(buffer, 0, want);
                    if (read <= 0)
                    {
                        break;
                    }

                    hasher.AppendData(buffer.AsSpan(0, read));
                    remaining -= read;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        byte[]? tail = null;
        if (!wantFullText && length > headLength)
        {
            var tailLength = (int)Math.Min(length - headLength, TailSampleBytes);
            if (tailLength > 0)
            {
                tail = new byte[tailLength];
                stream.Seek(length - tailLength, SeekOrigin.Begin);
                stream.ReadExactly(tail, 0, tailLength);
            }
        }

        var textSample = Math.Min(headLength, 4096);
        var isText = textSample > 0 && !head.AsSpan(0, textSample).Contains((byte)0);

        var textBlob = "";
        if (isScript)
        {
            textBlob = Encoding.UTF8.GetString(head);
            if (rest is not null)
            {
                textBlob += Encoding.UTF8.GetString(rest);
            }

            textBlob = textBlob.ToLowerInvariant();
        }

        return new Sample
        {
            Head = head,
            Length = length,
            Sha256 = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant(),
            IsText = isText,
            TextBlob = textBlob
        };
    }

    private static HeuristicVerdict BuildVerdict(
        string filePath,
        string fileType,
        string sha256,
        long length,
        List<HeuristicIndicator> indicators,
        HeuristicOptions options)
    {
        var score = Math.Clamp(indicators.Sum(i => i.Weight), 0, 100);
        return new HeuristicVerdict
        {
            FilePath = filePath,
            FileType = fileType,
            Sha256 = sha256,
            FileSize = length,
            Score = score,
            Threshold = options.Threshold,
            IsSuspicious = score >= options.Threshold,
            Indicators = indicators.OrderByDescending(i => i.Weight).ToList()
        };
    }

    private static void Add(List<HeuristicIndicator> list, string id, string description, string evidence, int weight)
    {
        if (list.Any(i => i.Id == id))
        {
            return;
        }

        list.Add(new HeuristicIndicator
        {
            Id = id,
            Description = description,
            Evidence = evidence,
            Weight = weight
        });
    }

    private static double Entropy(byte[] buffer, int offset, int count)
    {
        if (count <= 0 || offset < 0 || offset + count > buffer.Length)
        {
            return 0;
        }

        Span<int> histogram = stackalloc int[256];
        for (var i = 0; i < count; i++)
        {
            histogram[buffer[offset + i]]++;
        }

        double entropy = 0;
        for (var i = 0; i < 256; i++)
        {
            if (histogram[i] == 0)
            {
                continue;
            }

            var p = histogram[i] / (double)count;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    // ---------------- PE 结构解析 ----------------

    private sealed class PeSection
    {
        public string Name { get; init; } = "";
        public uint VirtualAddress { get; init; }
        public uint VirtualSize { get; init; }
        public uint RawOffset { get; init; }
        public uint RawSize { get; init; }
        public uint Characteristics { get; init; }
        public bool Executable => (Characteristics & 0x20000000u) != 0;
        public bool Writable => (Characteristics & 0x80000000u) != 0;
    }

    private sealed class PeLayout
    {
        public bool Is64 { get; private init; }
        public uint AddressOfEntryPoint { get; private init; }
        public uint ImportRva { get; private init; }
        public uint ImportSize { get; private init; }
        public List<PeSection> Sections { get; } = new();

        public static bool TryParse(byte[] buffer, out PeLayout layout)
        {
            layout = new PeLayout(false, 0, 0, 0);
            if (buffer.Length < 0x40 || buffer[0] != 'M' || buffer[1] != 'Z')
            {
                return false;
            }

            var peOffset = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(0x3C));
            if (peOffset <= 0 || peOffset + 24 > buffer.Length)
            {
                return false;
            }

            if (buffer[peOffset] != 'P' || buffer[peOffset + 1] != 'E' ||
                buffer[peOffset + 2] != 0 || buffer[peOffset + 3] != 0)
            {
                return false;
            }

            var sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(peOffset + 6));
            var optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(peOffset + 20));
            if (sectionCount > 96)
            {
                return false;
            }

            var optionalOffset = peOffset + 24;
            if (optionalOffset + 2 > buffer.Length)
            {
                return false;
            }

            var magic = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(optionalOffset));
            var is64 = magic == 0x20B;
            if (magic != 0x10B && magic != 0x20B)
            {
                return false;
            }

            var dataDirectoryOffset = optionalOffset + (is64 ? 112 : 96);
            if (dataDirectoryOffset + 16 > buffer.Length)
            {
                return false;
            }

            var entryPoint = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(optionalOffset + 16));
            var importRva = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(dataDirectoryOffset + 8));
            var importSize = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(dataDirectoryOffset + 12));

            var parsed = new PeLayout(is64, entryPoint, importRva, importSize);
            var sectionOffset = optionalOffset + optionalSize;
            for (var i = 0; i < sectionCount; i++)
            {
                var offset = sectionOffset + i * 40;
                if (offset + 40 > buffer.Length)
                {
                    break;
                }

                parsed.Sections.Add(new PeSection
                {
                    Name = Encoding.ASCII.GetString(buffer, offset, 8).TrimEnd('\0'),
                    VirtualSize = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 8)),
                    VirtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 12)),
                    RawSize = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 16)),
                    RawOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 20)),
                    Characteristics = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 36))
                });
            }

            layout = parsed;
            return true;
        }

        private PeLayout(bool is64, uint entryPoint, uint importRva, uint importSize)
        {
            Is64 = is64;
            AddressOfEntryPoint = entryPoint;
            ImportRva = importRva;
            ImportSize = importSize;
        }
    }

    private static HashSet<string> ReadImportNames(byte[] buffer, PeLayout pe)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (pe.ImportRva == 0 || pe.ImportSize == 0)
        {
            return names;
        }

        var descriptorOffset = RvaToOffset(pe.Sections, pe.ImportRva);
        if (descriptorOffset < 0 || descriptorOffset >= buffer.Length)
        {
            return names;
        }

        for (var i = 0; i < 64; i++)
        {
            var offset = descriptorOffset + i * 20;
            if (offset + 20 > buffer.Length)
            {
                break;
            }

            var nameRva = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset + 12));
            if (nameRva == 0)
            {
                break;
            }

            var nameOffset = RvaToOffset(pe.Sections, nameRva);
            if (nameOffset > 0 && nameOffset < buffer.Length)
            {
                names.Add(ReadCString(buffer, nameOffset, 96));
            }

            var thunkRva = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset));
            if (thunkRva == 0)
            {
                continue;
            }

            var thunkOffset = RvaToOffset(pe.Sections, thunkRva);
            if (thunkOffset < 0)
            {
                continue;
            }

            var entrySize = pe.Is64 ? 8 : 4;
            for (var k = 0; k < 512; k++)
            {
                var entryOffset = thunkOffset + k * entrySize;
                if (entryOffset + entrySize > buffer.Length)
                {
                    break;
                }

                ulong value;
                if (pe.Is64)
                {
                    value = BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(entryOffset));
                    if (value == 0)
                    {
                        break;
                    }

                    if ((value & 0x8000000000000000UL) != 0)
                    {
                        continue;
                    }

                    var functionOffset = RvaToOffset(pe.Sections, (uint)(value & 0x7FFFFFFF));
                    if (functionOffset > 0 && functionOffset + 2 < buffer.Length)
                    {
                        names.Add(ReadCString(buffer, functionOffset + 2, 128));
                    }
                }
                else
                {
                    value = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(entryOffset));
                    if (value == 0)
                    {
                        break;
                    }

                    if ((value & 0x80000000U) != 0)
                    {
                        continue;
                    }

                    var functionOffset = RvaToOffset(pe.Sections, (uint)value);
                    if (functionOffset > 0 && functionOffset + 2 < buffer.Length)
                    {
                        names.Add(ReadCString(buffer, functionOffset + 2, 128));
                    }
                }
            }
        }

        return names;
    }

    private static int RvaToOffset(List<PeSection> sections, uint rva)
    {
        foreach (var section in sections)
        {
            var size = Math.Max(section.VirtualSize, section.RawSize);
            if (rva < section.VirtualAddress || rva >= section.VirtualAddress + (long)size)
            {
                continue;
            }

            var delta = rva - section.VirtualAddress;
            if (delta >= section.RawSize)
            {
                return -1;
            }

            var offset = section.RawOffset + (long)delta;
            return offset > int.MaxValue ? -1 : (int)offset;
        }

        // 不对齐到节区的 RVA（例如头部数据）按文件偏移直读。
        return rva < int.MaxValue ? (int)rva : -1;
    }

    private static string ReadCString(byte[] buffer, int offset, int maxLength)
    {
        var end = offset;
        var limit = Math.Min(buffer.Length, offset + maxLength);
        while (end < limit && buffer[end] != 0)
        {
            end++;
        }

        return end == offset ? "" : Encoding.ASCII.GetString(buffer, offset, end - offset).Trim();
    }
}
