using System.IO;
using System.Text;
using AvFramework.Core;
using AvFramework.Core.Cloud;
using AvFramework.Core.Heuristics;
using AvFramework.Core.Models;
using AvFramework.Core.Notifications;
using AvFramework.Core.Settings;
using AvFramework.Core.Signatures;

namespace AvFramework.App;

/// <summary>
/// 特征库与增强引擎命令行工具。提供不依赖界面的库管理与检测能力：
///
///   --db-stats                      显示特征库统计
///   --db-import &lt;文件&gt;           导入规则（JSON / .yar 自动识别）
///   --db-export &lt;文件&gt;           导出规则（按扩展名：.json 或 .yar）
///   --db-whitelist &lt;路径&gt;       添加白名单（排除误报）
///   --db-unwhitelist &lt;路径&gt;     移除白名单
///   --db-list                       列出全部规则（含来源、标签）
///   --extract &lt;样本&gt;             从样本提取特征并打印预览
///   --extract-import &lt;样本&gt;      提取特征并直接导入特征库
///   --scan &lt;路径&gt;                 扫描文件或目录
///   --heuristic &lt;路径&gt;            启发式评分（可加 --sensitivity Lenient|Balanced|Aggressive）
///   --cloud-check &lt;文件|哈希&gt;     云端查证（需先配置 API Key 并启用云查杀）
///   --notify-sim                    演示四种打扰级别下的通知合并行为
///   --eicar-test                    用 EICAR 公开测试样本验证检测链路（自动清理）
/// </summary>
internal static class DictionaryTool
{
    public static int Run(string[] args)
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch
        {
            // 无控制台时忽略
        }

        var dataRoot = GetArg(args, "--data-dir");
        using var services = AvFrameworkServices.CreateDefault(dataRoot);

        var db = services.Signatures.Database;
        if (db is null)
        {
            Console.WriteLine("[失败] 当前特征库实现不支持库管理操作。");
            return 1;
        }

        if (Has(args, "--db-stats"))
        {
            return ShowStats(db);
        }

        if (Has(args, "--db-list"))
        {
            return ListRules(db);
        }

        if (TryGetArg(args, "--db-import", out var importPath))
        {
            return Import(db, importPath);
        }

        if (TryGetArg(args, "--db-export", out var exportPath))
        {
            return Export(db, exportPath);
        }

        if (TryGetArg(args, "--db-whitelist", out var whitePath))
        {
            db.AddWhitelist(whitePath, "命令行添加");
            Console.WriteLine("已加入白名单：" + whitePath);
            return 0;
        }

        if (TryGetArg(args, "--db-unwhitelist", out var unwhitePath))
        {
            var removed = db.RemoveWhitelist(unwhitePath);
            Console.WriteLine(removed ? "已移出白名单：" + unwhitePath : "白名单中没有该条目：" + unwhitePath);
            return removed ? 0 : 1;
        }

        if (TryGetArg(args, "--extract", out var samplePath))
        {
            return ExtractPreview(db, samplePath);
        }

        if (TryGetArg(args, "--extract-import", out var extractImportPath))
        {
            return ExtractAndImport(db, extractImportPath);
        }

        if (TryGetArg(args, "--db-remove", out var removeId))
        {
            return RemoveRules(db, removeId);
        }

        if (TryGetArg(args, "--db-remove-source", out var removeSource))
        {
            return RemoveRulesBySource(db, removeSource);
        }

        if (TryGetArg(args, "--scan", out var scanTarget))
        {
            return ScanPath(services, scanTarget);
        }

        if (TryGetArg(args, "--heuristic", out var heuristicTarget))
        {
            return HeuristicReport(services, heuristicTarget, args);
        }

        if (TryGetArg(args, "--cloud-check", out var cloudTarget))
        {
            return CloudCheck(services, cloudTarget);
        }

        if (Has(args, "--notify-sim"))
        {
            return NotifySimulation(services);
        }

        // 个人静默守护
        if (Has(args, "--guard-enable"))
        {
            services.ApplyPersonalGuardPreset();
            Console.WriteLine("已开启个人静默守护：");
            Console.WriteLine("  自动隔离：开启（仅对签名命中/云端共识等高置信结论）");
            Console.WriteLine("  启发式：开启，仅告警不处置");
            Console.WriteLine("  通知：完全静默，仅每周一份安全报告");
            Console.WriteLine("  监控：下载目录 + U 盘接入");
            Console.WriteLine("  监控目录：" + string.Join("、", services.Settings.RealTimePaths));
            return 0;
        }

        if (Has(args, "--guard-status"))
        {
            Console.WriteLine(services.Guard.DescribeState());
            Console.WriteLine($"周报周期：每 {services.Settings.GuardDigestDays} 天｜到期：{(services.Guard.IsDigestDue() ? "是" : "否")}");
            return 0;
        }

        if (Has(args, "--guard-report"))
        {
            Console.WriteLine(services.Guard.BuildDigest().FullText);
            return 0;
        }

        if (Has(args, "--guard-digest"))
        {
            var digest = services.Guard.TryEmitDigest();
            Console.WriteLine(digest is null ? "本周期尚未到期（或没有活动记录）" : digest.FullText);
            return digest is null ? 1 : 0;
        }

        if (Has(args, "--db-import-bazaar"))
        {
            return ImportBazaarHashes(services, args);
        }

        // 单文件深度分析 / 资源管理器右键菜单 / 更新检查
        if (TryGetArg(args, "--analyze", out var analyzePath))
        {
            return AnalyzeFile(services, analyzePath, showUi: false);
        }

        if (TryGetArg(args, "--check-ui", out var checkUiPath))
        {
            return AnalyzeFile(services, checkUiPath, showUi: true);
        }

        if (Has(args, "--check-update"))
        {
            return CheckUpdate(services);
        }

        if (Has(args, "--install-shell-menu"))
        {
            return ReportShell(services.Shell.Install());
        }

        if (Has(args, "--uninstall-shell-menu"))
        {
            return ReportShell(services.Shell.Uninstall());
        }

        if (Has(args, "--eicar-test"))
        {
            return EicarTest(services);
        }

        Console.WriteLine("用法：AvFramework.App.exe --db-stats | --db-list | --db-import <文件> | --db-export <文件>");
        Console.WriteLine("                             | --db-whitelist <路径> | --db-unwhitelist <路径>");
        Console.WriteLine("                             | --extract <样本> | --extract-import <样本> | --eicar-test");
        Console.WriteLine("                             | --scan <路径> | --heuristic <路径> | --cloud-check <文件|哈希>");
        Console.WriteLine("                             | --notify-sim");
        Console.WriteLine("                             | --guard-enable | --guard-status | --guard-report | --guard-digest");
        Console.WriteLine("                             | --db-import-bazaar [--limit N] [--auth-key K]");
        return 2;
    }

    private static int ShowStats(SignatureDatabase db)
    {
        var stats = db.GetStatistics();
        Console.WriteLine("特征库：" + db.FilePath);
        Console.WriteLine($"版本：{db.Info.Version}，更新于 {db.Info.UpdatedAt:yyyy-MM-dd HH:mm:ss}（来源 {db.Info.UpdatedBy}）");
        Console.WriteLine("说明：" + db.Info.Description);
        Console.WriteLine(stats.Describe());

        if (db.Whitelist.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine($"白名单（{db.Whitelist.Count} 条）：");
            foreach (var w in db.Whitelist)
            {
                Console.WriteLine($"  {w.Path}  {w.Reason}");
            }
        }

        return 0;
    }

    private static int ListRules(SignatureDatabase db)
    {
        var rules = db.Rules;
        Console.WriteLine($"{"ID",-42} {"类型",-12} {"级别",-9} {"来源",-14} 名称");
        Console.WriteLine(new string('-', 120));
        foreach (var r in rules.OrderBy(r => r.Kind).ThenBy(r => r.Id))
        {
            var id = r.Id.Length > 41 ? r.Id[..38] + "..." : r.Id;
            var src = (r.Source ?? "").Length > 13 ? (r.Source ?? "")[..11] + ".." : r.Source ?? "";
            Console.WriteLine($"{id,-42} {r.KindText,-12} {r.SeverityText,-9} {src,-14} {r.Name}");
        }

        Console.WriteLine();
        Console.WriteLine($"共 {rules.Count} 条（启用 {rules.Count(r => r.Enabled)}）");
        return 0;
    }

    private static int Import(SignatureDatabase db, string path)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine("[失败] 文件不存在：" + path);
            return 1;
        }

        var result = db.ImportFile(path);
        Console.WriteLine($"导入 {Path.GetFileName(path)}：{result.Summary}");

        foreach (var issue in result.Issues.Take(20))
        {
            Console.WriteLine("  " + issue);
        }

        foreach (var warning in result.Warnings.Take(20))
        {
            Console.WriteLine("  [警告] " + warning);
        }

        return result.Success ? 0 : 1;
    }

    private static int Export(SignatureDatabase db, string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var content = ext is ".yar" or ".yara" ? db.ExportYara() : db.ExportJson();

        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(path, content, new UTF8Encoding(false));
        Console.WriteLine($"已导出到 {Path.GetFullPath(path)}（{content.Length} 字节）");
        return 0;
    }

    private static int ExtractPreview(SignatureDatabase db, string samplePath)
    {
        if (!File.Exists(samplePath))
        {
            Console.WriteLine("[失败] 样本不存在：" + samplePath);
            return 1;
        }

        var result = SignatureExtractor.Extract(samplePath);
        Console.WriteLine("样本：" + result.FilePath);
        Console.WriteLine($"大小：{result.FileSize} 字节，SHA-256：{result.Sha256}");
        foreach (var note in result.Notes)
        {
            Console.WriteLine("  " + note);
        }

        Console.WriteLine();
        Console.WriteLine($"提取到 {result.Rules.Count} 条规则（预览，未写入特征库）：");
        foreach (var rule in result.Rules)
        {
            Console.WriteLine($"  [{rule.Kind}] {rule.Name}");
            Console.WriteLine($"     {rule.PatternShort}");
        }

        Console.WriteLine();
        Console.WriteLine("如需写入特征库，请使用 --extract-import <样本>");
        return 0;
    }

    private static int ExtractAndImport(SignatureDatabase db, string samplePath)
    {
        if (!File.Exists(samplePath))
        {
            Console.WriteLine("[失败] 样本不存在：" + samplePath);
            return 1;
        }

        var extraction = SignatureExtractor.Extract(samplePath);
        var result = db.Import(
            System.Text.Json.JsonSerializer.Serialize(extraction.Rules),
            "extractor:" + Path.GetFileName(samplePath));

        Console.WriteLine($"从 {Path.GetFileName(samplePath)} 提取 {extraction.Rules.Count} 条规则");
        Console.WriteLine("导入结果：" + result.Summary);
        return result.Success ? 0 : 1;
    }

    /// <summary>按 ID 删除一条规则。</summary>
    private static int RemoveRules(SignatureDatabase db, string id)
    {
        var removed = db.Remove(id);
        Console.WriteLine(removed ? "已删除规则：" + id : "未找到规则：" + id);
        return removed ? 0 : 1;
    }

    /// <summary>
    /// 按来源子串批量删除规则（例如移除误报率高的类别）。
    /// 用于清理"技术上正确、但用作病毒特征必然误报"的规则集。
    /// </summary>
    private static int RemoveRulesBySource(SignatureDatabase db, string sourceContains)
    {
        var targets = db.Rules
            .Where(r => (r.Source ?? "").Contains(sourceContains, StringComparison.OrdinalIgnoreCase))
            .Select(r => r.Id)
            .ToList();

        if (targets.Count == 0)
        {
            Console.WriteLine("没有来源包含该子串的规则：" + sourceContains);
            return 1;
        }

        foreach (var id in targets)
        {
            db.Remove(id);
        }

        Console.WriteLine($"已按来源删除 {targets.Count} 条规则（来源包含 \"{sourceContains}\"）");
        return 0;
    }

    /// <summary>扫描文件或目录，列出命中的规则。用于验证特征库的检出与误报情况。</summary>
    private static int ScanPath(AvFrameworkServices services, string target)
    {
        if (!File.Exists(target) && !Directory.Exists(target))
        {
            Console.WriteLine("[失败] 路径不存在：" + target);
            return 1;
        }

        var kind = File.Exists(target) ? ScanTargetKind.File : ScanTargetKind.Directory;
        var result = services.Scanner
            .ScanAsync(new ScanRequest
            {
                Kind = kind,
                Paths = new List<string> { target },
                ThreadCount = Math.Min(4, Environment.ProcessorCount)
            })
            .GetAwaiter()
            .GetResult();

        Console.WriteLine($"扫描 {target}");
        Console.WriteLine($"文件 {result.FilesScanned}，威胁 {result.Detections.Count}，" +
                          $"白名单放行 {result.FilesWhitelisted}，错误 {result.Errors}，" +
                          $"耗时 {result.Duration.TotalSeconds:F2}s");

        if (result.Detections.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("命中明细：");
            foreach (var d in result.Detections.Take(50))
            {
                Console.WriteLine($"  {d.FileName}  <-  {d.RuleName}（{d.RuleId}）");
            }

            if (result.Detections.Count > 50)
            {
                Console.WriteLine($"  …共 {result.Detections.Count} 条");
            }
        }

        return result.Detections.Count == 0 ? 0 : 1;
    }

    /// <summary>
    /// 用 EICAR 标准测试字符串验证检测链路能真正命中。
    ///
    /// 关键点：Windows Defender 等系统杀软会在 EICAR 内容**落盘后立即拦截**
    /// （连写入后读取都会抛 "文件包含病毒"）。因此这里：
    ///   1. 纯粹在内存中对字节做规则匹配（不落盘，不会被拦截）——验证匹配引擎；
    ///   2. 可选地尝试落盘扫描，若被系统杀软拦截，说明 EICAR 样本本身有效，属符合预期。
    /// </summary>
    private static int EicarTest(AvFrameworkServices services)
    {
        var sample = PublicTestSamples.BuildEicarBytes();
        var rules = services.Signatures.Rules;

        Console.WriteLine($"EICAR 标准测试字符串：{sample.Length} 字节（公开测试样本，非病毒）");

        // 1) 内存验证：不写磁盘，直接走规则匹配。
        var memoryHit = MatchInMemory(sample, rules);
        Console.WriteLine(memoryHit is not null
            ? $"[PASS] 匹配引擎在内存中命中：{memoryHit.RuleName}"
            : "[FAIL] 匹配引擎未命中 EICAR 测试字符串");

        // 2) 落盘验证（可能被系统杀软拦截，拦截本身也是正面信号）。
        var tempDir = Path.Combine(Path.GetTempPath(), "avfw-eicar-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var path = PublicTestSamples.CreateEicarFile(tempDir, "eicar-test.txt");
            Console.WriteLine("已生成 EICAR 文件：" + path);

            if (PublicTestSamples.IsBlockedBySystemAntivirus(path))
            {
                Console.WriteLine("[INFO] 该文件已被系统杀软（如 Windows Defender）拦截——" +
                                  "这恰好证明 EICAR 样本有效；检测结论以内存验证为准。");
            }
            else
            {
                var result = services.Scanner
                    .ScanAsync(new ScanRequest
                    {
                        Kind = ScanTargetKind.File,
                        Paths = new List<string> { path },
                        ThreadCount = 1
                    })
                    .GetAwaiter()
                    .GetResult();

                var fileHit = result.Detections.Any(d => d.RuleId.StartsWith(PublicTestSamples.RuleIdPrefix));
                Console.WriteLine(fileHit
                    ? $"[PASS] 文件扫描命中：{result.Detections[0].RuleName}"
                    : "[FAIL] 文件扫描未命中 EICAR");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.WriteLine("[INFO] 写入/读取 EICAR 文件时被系统杀软拦截（符合预期）：" + ex.Message);
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, true);
                }
            }
            catch
            {
                // 清理失败不影响结果
            }
        }

        return memoryHit is not null ? 0 : 1;
    }

    /// <summary>
    /// 纯内存匹配：把字节写入内存流并复用同一套规则匹配逻辑，不触碰磁盘。
    /// 直接用 <see cref="SignatureMatcher"/>（与流式匹配器语义一致的整块匹配实现）。
    /// </summary>
    private static Detection? MatchInMemory(byte[] sample, IReadOnlyList<SignatureRule> rules)
    {
        var sha256 = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(sample)).ToLowerInvariant();
        return SignatureMatcher.Match("<memory>", sample, sha256, rules, sample.Length);
    }

    /// <summary>
    /// 启发式评分报告：打印可解释的分数与逐条证据。
    /// 目录模式只打印可疑文件（超过 20 个文件时），避免刷屏。
    /// </summary>
    private static int HeuristicReport(AvFrameworkServices services, string target, string[] args)
    {
        var options = services.HeuristicOptions.Clone();
        if (TryGetArg(args, "--sensitivity", out var raw) &&
            Enum.TryParse<HeuristicSensitivity>(raw, true, out var sensitivity))
        {
            options.Sensitivity = sensitivity;
        }

        var files = new List<string>();
        if (File.Exists(target))
        {
            files.Add(target);
        }
        else if (Directory.Exists(target))
        {
            files.AddRange(Directory.EnumerateFiles(target, "*", SearchOption.AllDirectories).Take(200));
        }
        else
        {
            Console.WriteLine("路径不存在：" + target);
            return 1;
        }

        Console.WriteLine($"启发式评分：灵敏度 {options.Sensitivity}，告警阈值 {options.Threshold} 分，目标 {files.Count} 个文件");
        Console.WriteLine();

        var suspicious = 0;
        foreach (var file in files)
        {
            var verdict = HeuristicScanner.AnalyzeFile(file, options);
            if (verdict.IsSuspicious)
            {
                suspicious++;
            }
            else if (files.Count > 20)
            {
                continue;
            }

            var mark = verdict.IsSuspicious ? "[可疑]" : "[正常]";
            var label = verdict.IsSuspicious ? file : Path.GetFileName(file);
            Console.WriteLine($"{mark} {verdict.Score,3}/100  {verdict.FileType,-6} {label}");
            if (verdict.IsSuspicious || files.Count <= 20)
            {
                foreach (var indicator in verdict.Indicators)
                {
                    Console.WriteLine($"          +{indicator.Weight,2}  {indicator.Description}" +
                                      (string.IsNullOrEmpty(indicator.Evidence) ? "" : $"（{indicator.Evidence}）"));
                }
            }
        }

        Console.WriteLine();
        Console.WriteLine($"结果：可疑 {suspicious} / {files.Count} 个文件（启发式结论仅告警，不自动处置）");
        return 0;
    }

    /// <summary>云端查证单个文件或哈希，打印共识结论。</summary>
    private static int CloudCheck(AvFrameworkServices services, string target)
    {
        if (!services.CloudOptions.Enabled)
        {
            Console.WriteLine("[跳过] 云查杀未启用。请在界面「增强防护 → 云查杀」中开启，并填写 API Key。");
            return 1;
        }

        if (services.Cloud.Providers.Count == 0)
        {
            Console.WriteLine("[跳过] 没有可用的云端服务商（VirusTotal / MalwareBazaar 的 Key 都为空）。");
            return 1;
        }

        CloudReputationResult result;
        if (File.Exists(target))
        {
            Console.WriteLine($"文件：{target}（{new FileInfo(target).Length} 字节）");
            result = services.Cloud.CheckFileAsync(target).GetAwaiter().GetResult();
        }
        else if (target.Length == 64 && target.All(Uri.IsHexDigit))
        {
            result = services.Cloud.CheckAsync(target).GetAwaiter().GetResult();
        }
        else
        {
            Console.WriteLine("既不是存在的文件，也不是 64 位十六进制 SHA-256：" + target);
            return 1;
        }

        Console.WriteLine($"哈希：{result.Sha256}");
        Console.WriteLine($"结论：{result.Status} — {result.Message}");
        Console.WriteLine($"引擎：{result.RatioText}｜服务商：{string.Join(", ", result.Sources)}｜缓存命中：{(result.FromCache ? "是" : "否")}");
        if (!string.IsNullOrWhiteSpace(result.ThreatName))
        {
            Console.WriteLine($"标签：{result.ThreatName}");
        }

        Console.WriteLine("隐私说明：本次只发送了文件哈希，未上传文件内容。");
        return result.IsMalicious ? 1 : 0;
    }

    /// <summary>演示四种打扰级别下"6 条连续告警"的通知行为差异。</summary>
    private static int NotifySimulation(AvFrameworkServices services)
    {
        var options = services.NotificationOptions;
        var original = options.Clone();

        Console.WriteLine("通知策略演示：连续 6 条告警在四种打扰级别下的表现");
        Console.WriteLine("（限频设为 2 条/小时以展示压制效果，全屏免打扰在命令行中关闭）");
        Console.WriteLine();

        try
        {
            options.CoalesceWindowMs = 0;
            options.MaxNotificationsPerHour = 2;
            options.SuppressWhenFullScreen = false;

            foreach (var verbosity in new[]
                     {
                         NotificationVerbosity.Silent,
                         NotificationVerbosity.Quiet,
                         NotificationVerbosity.Normal,
                         NotificationVerbosity.Verbose
                     })
            {
                services.Notifications.Reset();
                options.Verbosity = verbosity;
                Console.WriteLine($"== {verbosity} ==");

                for (var i = 0; i < 6; i++)
                {
                    var detection = new Detection
                    {
                        FilePath = $@"C:\demo\threat{i}.exe",
                        RuleName = "演示规则",
                        RuleId = "DEMO-" + i,
                        Severity = i == 0 ? ThreatSeverity.High : ThreatSeverity.Medium,
                        Engine = "Signature"
                    };

                    var decision = services.Notifications.Decide(detection);
                    if (decision.Batch is not null)
                    {
                        Console.WriteLine($"  立即提示：{decision.Batch.Title}｜{OneLine(decision.Batch.Text)}");
                    }

                    var due = services.Notifications.TryTakeDue();
                    if (due is not null)
                    {
                        Console.WriteLine($"  合并提示：{due.Title}｜{OneLine(due.Text)}");
                    }
                }

                Console.WriteLine($"  状态：{services.Notifications.DescribeState()}");
                Console.WriteLine();
            }
        }
        finally
        {
            options.Verbosity = original.Verbosity;
            options.CoalesceWindowMs = original.CoalesceWindowMs;
            options.MaxNotificationsPerHour = original.MaxNotificationsPerHour;
            options.SuppressWhenFullScreen = original.SuppressWhenFullScreen;
            services.Notifications.Reset();
        }

        return 0;
    }

    /// <summary>
    /// 从 MalwareBazaar 拉取最近的恶意样本哈希并导入特征库（只取哈希，不下载样本文件）。
    /// 需要 abuse.ch Auth-Key：可用 --auth-key 临时指定，或先在界面里配置。
    /// </summary>
    private static int ImportBazaarHashes(AvFrameworkServices services, string[] args)
    {
        if (TryGetArg(args, "--auth-key", out var authKey) && !string.IsNullOrWhiteSpace(authKey))
        {
            services.Settings.MalwareBazaarAuthKey = authKey.Trim();
            try
            {
                services.SaveSettings();
            }
            catch
            {
                // 保存失败不影响本次导入。
            }
        }

        if (string.IsNullOrWhiteSpace(services.Settings.MalwareBazaarAuthKey))
        {
            Console.WriteLine("[跳过] 未配置 abuse.ch Auth-Key。");
            Console.WriteLine("       方式一：--db-import-bazaar --auth-key <你的Auth-Key>");
            Console.WriteLine("       方式二：界面「增强防护 → 云查杀」填入 MalwareBazaar Auth-Key 后保存");
            return 1;
        }

        var limit = MalwareHashFeedImporter.MaxBatchSize;
        if (TryGetArg(args, "--limit", out var limitText) && int.TryParse(limitText, out var parsed))
        {
            limit = Math.Clamp(parsed, 1, MalwareHashFeedImporter.MaxBatchSize);
        }

        Console.WriteLine($"正在从 MalwareBazaar 拉取最近 {limit} 条样本哈希（只取哈希，不下载样本文件）…");
        var summary = services.ImportMalwareHashFeedAsync(limit).GetAwaiter().GetResult();
        Console.WriteLine((summary.Ok ? "[PASS] " : "[FAIL] ") + summary.Message);

        if (summary.Ok)
        {
            var db = services.Signatures.Database;
            Console.WriteLine($"当前特征库：" + (db?.GetStatistics().Describe() ?? "未知"));
            Console.WriteLine("提示：哈希规则是确定性匹配（几乎零误报），与启发式互补；建议每 1-2 周更新一次。");
        }

        return summary.Ok ? 0 : 1;
    }

    private static string OneLine(string text) => text.Replace("\r", " ").Replace("\n", " / ");

    /// <summary>单文件深度分析：类型识别 + 特征库 + 启发式（+ 可选云端）。</summary>
    private static int AnalyzeFile(AvFrameworkServices services, string path, bool showUi)
    {
        if (!File.Exists(path))
        {
            var message = "文件不存在：" + path;
            Console.WriteLine(message);
            if (showUi)
            {
                System.Windows.MessageBox.Show(message, "AV Framework 文件检查",
                    System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
            }

            return 1;
        }

        // 右键菜单触发时不自动外发哈希；只有用户显式开启云查杀且配了 Key 才查。
        services.Analysis.IncludeCloud =
            services.CloudOptions.Enabled && services.Cloud.Providers.Count > 0;

        var report = services.Analysis.AnalyzeAsync(path).GetAwaiter().GetResult();
        var text = report.ToText();

        // 文件被系统杀软锁定/拦截读取时，报告里已有说明；这里不再抛异常。
        Console.WriteLine(text);

        if (showUi)
        {
            System.Windows.MessageBox.Show(text, "AV Framework 文件检查",
                System.Windows.MessageBoxButton.OK,
                report.SignatureMatches.Count > 0
                    ? System.Windows.MessageBoxImage.Warning
                    : System.Windows.MessageBoxImage.Information);
        }

        return report.SignatureMatches.Count > 0 ? 1 : 0;
    }

    /// <summary>检查 GitHub 是否有新版本。</summary>
    private static int CheckUpdate(AvFrameworkServices services)
    {
        var result = services.CheckForUpdatesAsync().GetAwaiter().GetResult();
        Console.WriteLine((result.Ok ? "[PASS] " : "[INFO] ") + result.Message);
        if (result.HasUpdate && !string.IsNullOrWhiteSpace(result.ReleaseUrl))
        {
            Console.WriteLine("发布页：" + result.ReleaseUrl);
        }

        return result.Ok ? 0 : 1;
    }

    private static int ReportShell(ShellIntegrationResult result)
    {
        Console.WriteLine((result.Ok ? "[PASS] " : "[FAIL] ") + result.Message);
        return result.Ok ? 0 : 1;
    }

    private static bool Has(string[] args, string name) =>
        args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));

    private static bool TryGetArg(string[] args, string name, out string value)
    {
        value = "";
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
            {
                value = args[i + 1];
                return true;
            }
        }

        return false;
    }

    private static string? GetArg(string[] args, string name) =>
        TryGetArg(args, name, out var v) ? v : null;
}
