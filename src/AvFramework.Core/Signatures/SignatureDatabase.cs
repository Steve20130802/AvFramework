using System.Text.Json;
using System.Text.Json.Serialization;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 特征库管理：在 <see cref="JsonSignatureStore"/> 之上提供“库”级能力——
/// 导入/导出（含 YARA 文件）、校验、去重、白名单（排除）、统计、版本与热重载。
///
/// 设计原则：
/// - 所有修改先经过 <see cref="SignatureValidator"/> 校验，坏规则不入库；
/// - 去重基于内容指纹（<see cref="SignatureRule.DedupKey"/>），同内容不同 ID 不会被重复导入；
/// - 白名单命中的文件直接放行，用于排除误报（例如把构建产物目录、自家安装目录加白）；
/// - 写入采用“临时文件 + 覆盖移动”，避免写到一半损坏特征库。
/// </summary>
public sealed class SignatureDatabase
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly object _gate = new();
    private readonly List<SignatureRule> _rules = new();
    private readonly List<WhitelistEntry> _whitelist = new();

    public string FilePath { get; }
    public SignatureDatabaseInfo Info { get; private set; } = new();

    /// <summary>规则变更后触发，供扫描器/界面刷新缓存。</summary>
    public event EventHandler? Changed;

    public SignatureDatabase(string filePath)
    {
        FilePath = filePath;
    }

    /// <summary>当前规则快照（只读副本，避免调用方修改内部状态）。</summary>
    public IReadOnlyList<SignatureRule> Rules
    {
        get
        {
            lock (_gate)
            {
                return _rules.Select(r => r.Clone()).ToList();
            }
        }
    }

    public IReadOnlyList<WhitelistEntry> Whitelist
    {
        get
        {
            lock (_gate)
            {
                return _whitelist.ToList();
            }
        }
    }

    // ---------------- 持久化 ----------------

    /// <summary>特征库文件格式：规则 + 元信息 + 白名单。</summary>
    private sealed class DatabaseFile
    {
        public SignatureDatabaseInfo? Info { get; set; }
        public List<SignatureRule> Rules { get; set; } = new();
        public List<WhitelistEntry> Whitelist { get; set; } = new();
    }

    public void Load()
    {
        lock (_gate)
        {
            if (!File.Exists(FilePath))
            {
                WriteBuiltInDatabase();
            }

            string json;
            try
            {
                json = File.ReadAllText(FilePath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // 极端情况：另一个进程正在写入/文件暂时不可读。
                Thread.Sleep(60);
                try
                {
                    json = File.ReadAllText(FilePath);
                }
                catch (Exception retryEx) when (retryEx is IOException or UnauthorizedAccessException)
                {
                    // 仍然不可读（只读目录、磁盘满等）：退回内存版本，
                    // 保证引擎可用，而不是让整个程序启动失败。
                    LoadBuiltInRulesIntoMemory();
                    return;
                }
            }

            // 兼容两种格式：纯规则数组（旧版）与带元信息的对象（新版）。
            DatabaseFile? db = null;

            if (json.TrimStart().StartsWith('['))
            {
                var legacy = JsonSerializer.Deserialize<List<SignatureRule>>(json, JsonOptions) ?? new();
                db = new DatabaseFile
                {
                    Info = new SignatureDatabaseInfo { Description = "已从旧版规则数组迁移", Version = 1 },
                    Rules = legacy
                };
            }
            else
            {
                db = JsonSerializer.Deserialize<DatabaseFile>(json, JsonOptions) ?? new DatabaseFile();
            }

            _rules.Clear();
            _whitelist.Clear();
            _rules.AddRange(db.Rules ?? new List<SignatureRule>());
            _whitelist.AddRange(db.Whitelist ?? new List<WhitelistEntry>());
            Info = db.Info ?? new SignatureDatabaseInfo();

            foreach (var r in _rules)
            {
                r.Tags ??= new List<string>();
            }
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    public void Reload() => Load();

    public void Save()
    {
        lock (_gate)
        {
            Info.Version++;
            Info.UpdatedAt = DateTimeOffset.Now;
            WriteFileLocked();
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    private void WriteFileLocked()
    {
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var payload = new DatabaseFile
        {
            Info = Info.Clone(),
            Rules = _rules,
            Whitelist = _whitelist
        };

        var json = JsonSerializer.Serialize(payload, JsonOptions);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, FilePath, overwrite: true);
    }

    /// <summary>特征库文件不可用时，退回内存内置规则（不落盘、不抛异常）。</summary>
    private void LoadBuiltInRulesIntoMemory()
    {
        var rules = LoadEmbeddedSampleRules();
        rules.AddRange(PublicTestSamples.BuildRules());

        _rules.Clear();
        _whitelist.Clear();
        _rules.AddRange(rules);
        Info = new SignatureDatabaseInfo
        {
            Version = 1,
            Description = "内置演示特征库（内存副本：特征库文件不可读）",
            UpdatedAt = DateTimeOffset.Now,
            UpdatedBy = "builtin-memory"
        };

        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>首次运行：写出内置库（演示规则 + EICAR 公开测试样本）。</summary>
    private void WriteBuiltInDatabase()
    {
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var rules = LoadEmbeddedSampleRules();
        rules.AddRange(PublicTestSamples.BuildRules());

        var payload = new DatabaseFile
        {
            Info = new SignatureDatabaseInfo
            {
                Version = 1,
                Description = "内置演示特征库（含 EICAR 公开测试样本；不含真实病毒特征）",
                UpdatedAt = DateTimeOffset.Now,
                UpdatedBy = "builtin"
            },
            Rules = rules
        };

        var json = JsonSerializer.Serialize(payload, JsonOptions);

        // 并发首次启动：界面与命令行（或两个命令行实例）可能同时发现文件缺失。
        // 用"唯一临时文件 + 原子移动"避免读到半个文件；谁先移动成功谁生效，
        // 后到者发现目标已存在就直接采用。
        for (var attempt = 0; attempt < 10; attempt++)
        {
            if (File.Exists(FilePath))
            {
                return;
            }

            var temp = FilePath + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
            try
            {
                File.WriteAllText(temp, json);
                File.Move(temp, FilePath, overwrite: false);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                TryDeleteFile(temp);
                if (File.Exists(FilePath))
                {
                    return;
                }

                Thread.Sleep(50 * (attempt + 1));
            }
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // 临时文件清理失败不影响主流程。
        }
    }

    private static List<SignatureRule> LoadEmbeddedSampleRules()
    {
        var assembly = typeof(SignatureDatabase).Assembly;
        var resourceName = assembly.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith("signatures.sample.json", StringComparison.OrdinalIgnoreCase));
        if (resourceName is null)
        {
            return new List<SignatureRule>();
        }

        using var stream = assembly.GetManifestResourceStream(resourceName)!;
        using var reader = new StreamReader(stream);
        var rules = JsonSerializer.Deserialize<List<SignatureRule>>(reader.ReadToEnd(), JsonOptions)
                    ?? new List<SignatureRule>();
        foreach (var r in rules)
        {
            r.Source = string.IsNullOrEmpty(r.Source) ? "builtin" : r.Source;
        }
        return rules;
    }

    // ---------------- 导入 ----------------

    /// <summary>导入规则（JSON 或 YARA 文本自动识别）。</summary>
    public ImportResult Import(string content, string sourceName = "import", bool replaceById = true)
    {
        ArgumentNullException.ThrowIfNull(content);

        var candidates = new List<SignatureRule>();
        var result = new ImportResult();

        var trimmed = content.TrimStart();
        if (trimmed.StartsWith('[') || trimmed.StartsWith('{') && !trimmed.StartsWith("rule", StringComparison.OrdinalIgnoreCase))
        {
            candidates.AddRange(ParseJsonRules(content, result));
        }
        else
        {
            candidates.AddRange(ParseYaraRules(content, result));
        }

        MergeInto(candidates, sourceName, replaceById, result);
        return result;
    }

    /// <summary>从文件导入；.yar/.yara 按 YARA 解析，其他按 JSON。</summary>
    public ImportResult ImportFile(string path, bool replaceById = true)
    {
        var content = File.ReadAllText(path);
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var result = ext is ".yar" or ".yara" or ".txt"
            ? MergeFromCandidates(ParseYaraRules(content, new ImportResult()), path, replaceById)
            : Import(content, path, replaceById);
        return result;
    }

    /// <summary>
    /// 直接导入已构造好的规则对象（例如从恶意哈希源批量生成）。
    /// 走与文本导入完全相同的校验/去重/落盘流程。
    /// </summary>
    public ImportResult ImportRules(IEnumerable<SignatureRule> rules, string sourceName = "import", bool replaceById = true)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var result = new ImportResult();
        MergeInto(rules.ToList(), sourceName, replaceById, result);
        return result;
    }

    private ImportResult MergeFromCandidates(List<SignatureRule> candidates, string source, bool replaceById)
    {
        var result = new ImportResult();
        MergeInto(candidates, source, replaceById, result);
        return result;
    }

    private static IEnumerable<SignatureRule> ParseJsonRules(string content, ImportResult result)
    {
        try
        {
            var trimmed = content.TrimStart();
            List<SignatureRule>? rules;
            if (trimmed.StartsWith('{'))
            {
                var db = JsonSerializer.Deserialize<DatabaseFile>(content, JsonOptions);
                rules = db?.Rules;
            }
            else
            {
                rules = JsonSerializer.Deserialize<List<SignatureRule>>(content, JsonOptions);
            }

            return rules ?? new List<SignatureRule>();
        }
        catch (JsonException ex)
        {
            result.Issues.Add(new RuleIssue("<json>", "JSON 解析失败：" + ex.Message, true));
            result.Rejected++;
            return Array.Empty<SignatureRule>();
        }
    }

    private static List<SignatureRule> ParseYaraRules(string content, ImportResult result)
    {
        var parse = YaraParser.Parse(content);
        result.Warnings.AddRange(parse.Warnings);
        if (parse.Rules.Count == 0)
        {
            result.Issues.Add(new RuleIssue("<yara>", "未解析出任何 YARA 规则", true));
            result.Rejected++;
        }

        return parse.Rules.Select(r => YaraParser.ToSignatureRule(r)).ToList();
    }

    private void MergeInto(List<SignatureRule> candidates, string sourceName, bool replaceById, ImportResult result)
    {
        lock (_gate)
        {
            foreach (var rule in candidates)
            {
                if (string.IsNullOrWhiteSpace(rule.Source))
                {
                    rule.Source = sourceName;
                }

                var issues = SignatureValidator.Validate(rule);
                result.Issues.AddRange(issues);
                if (issues.Any(i => i.IsError))
                {
                    result.Rejected++;
                    continue;
                }

                // 去重：内容指纹相同即视为重复
                var key = rule.DedupKey;
                var duplicate = _rules.FirstOrDefault(r => r.DedupKey == key);
                if (duplicate is not null)
                {
                    if (replaceById && !string.Equals(duplicate.Id, rule.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        // 同内容不同 ID：保留原规则，避免同一特征被重复匹配
                        result.SkippedDuplicates++;
                        continue;
                    }

                    if (!replaceById)
                    {
                        result.SkippedDuplicates++;
                        continue;
                    }
                }

                var existing = _rules.FirstOrDefault(r => string.Equals(r.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                if (existing is not null)
                {
                    var index = _rules.IndexOf(existing);
                    _rules[index] = rule;
                    result.Updated++;
                }
                else
                {
                    _rules.Add(rule);
                    result.Added++;
                }
            }

            if (result.Added > 0 || result.Updated > 0)
            {
                Info.ImportCount++;
                Info.UpdatedBy = "import:" + sourceName;
                WriteFileLocked();
            }
        }

        if (result.Added > 0 || result.Updated > 0)
        {
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    // ---------------- 导出 ----------------

    public string ExportJson() => JsonSerializer.Serialize(Rules, JsonOptions);

    public string ExportDatabaseJson()
    {
        lock (_gate)
        {
            return JsonSerializer.Serialize(new DatabaseFile
            {
                Info = Info.Clone(),
                Rules = _rules,
                Whitelist = _whitelist
            }, JsonOptions);
        }
    }

    /// <summary>导出为 YARA 规则集（仅包含 Kind==Yara 的规则）。</summary>
    public string ExportYara()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("// 由 AV Framework 导出的 YARA 规则集");
        sb.AppendLine("// 仅包含库中类型为 Yara 的规则");
        sb.AppendLine();

        foreach (var rule in Rules.Where(r => r.Kind == SignatureKind.Yara))
        {
            sb.AppendLine(rule.YaraSource ?? rule.Pattern);
            sb.AppendLine();
        }

        return sb.ToString();
    }

    // ---------------- 白名单 ----------------

    /// <summary>添加白名单（排除）条目。path 支持文件名或目录前缀匹配。</summary>
    public void AddWhitelist(string path, string reason = "")
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        lock (_gate)
        {
            if (_whitelist.Any(w => string.Equals(w.Path, path, StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }

            _whitelist.Add(new WhitelistEntry
            {
                Path = path,
                Reason = reason,
                AddedAt = DateTimeOffset.Now
            });
            WriteFileLocked();
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    public bool RemoveWhitelist(string path)
    {
        lock (_gate)
        {
            var removed = _whitelist.RemoveAll(w => string.Equals(w.Path, path, StringComparison.OrdinalIgnoreCase)) > 0;
            if (removed)
            {
                WriteFileLocked();
            }

            return removed;
        }
    }

    /// <summary>判断某路径是否被白名单放行。</summary>
    public bool IsWhitelisted(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        lock (_gate)
        {
            foreach (var entry in _whitelist)
            {
                if (entry.Matches(filePath))
                {
                    return true;
                }
            }
        }

        return false;
    }

    // ---------------- 规则管理 ----------------

    public bool SetEnabled(string id, bool enabled)
    {
        lock (_gate)
        {
            var rule = _rules.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
            if (rule is null)
            {
                return false;
            }

            rule.Enabled = enabled;
            WriteFileLocked();
        }

        Changed?.Invoke(this, EventArgs.Empty);
        return true;
    }

    public bool Remove(string id)
    {
        lock (_gate)
        {
            var removed = _rules.RemoveAll(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase)) > 0;
            if (removed)
            {
                WriteFileLocked();
            }

            return removed;
        }
    }

    public SignatureStatistics GetStatistics()
    {
        var rules = Rules;
        var stats = new SignatureStatistics
        {
            Total = rules.Count,
            Enabled = rules.Count(r => r.Enabled)
        };

        foreach (var g in rules.GroupBy(r => r.Kind))
        {
            stats.ByKind[g.Key] = g.Count();
        }

        foreach (var g in rules.GroupBy(r => r.Severity))
        {
            stats.BySeverity[g.Key] = g.Count();
        }

        foreach (var g in rules.GroupBy(r => r.Source ?? ""))
        {
            stats.BySource[g.Key] = g.Count();
        }

        stats.DuplicateGroups = rules.GroupBy(r => r.DedupKey).Count(g => g.Count() > 1);
        return stats;
    }
}

/// <summary>白名单条目：排除误报。</summary>
public sealed class WhitelistEntry
{
    /// <summary>要放行的路径：可以是完整文件路径，也可以是目录（其下全部放行）。</summary>
    public string Path { get; set; } = "";
    public string Reason { get; set; } = "";
    public DateTimeOffset AddedAt { get; set; } = DateTimeOffset.Now;

    public bool Matches(string filePath)
    {
        if (string.IsNullOrWhiteSpace(Path))
        {
            return false;
        }

        string full;
        string entryFull;
        try
        {
            full = System.IO.Path.GetFullPath(filePath);
            entryFull = System.IO.Path.GetFullPath(Path);
        }
        catch
        {
            return false;
        }

        if (string.Equals(full, entryFull, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var prefix = entryFull.TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        return full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}
