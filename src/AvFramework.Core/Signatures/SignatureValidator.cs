using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>特征库元信息（版本、来源、更新时间）。</summary>
public sealed class SignatureDatabaseInfo
{
    /// <summary>库版本号，每次成功导入/保存递增。</summary>
    public int Version { get; set; } = 1;

    /// <summary>库描述。</summary>
    public string Description { get; set; } = "";

    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.Now;

    public string UpdatedBy { get; set; } = "";

    /// <summary>累计导入次数（用于审计）。</summary>
    public int ImportCount { get; set; }

    public SignatureDatabaseInfo Clone() => new()
    {
        Version = Version,
        Description = Description,
        UpdatedAt = UpdatedAt,
        UpdatedBy = UpdatedBy,
        ImportCount = ImportCount
    };
}

/// <summary>单条规则的校验问题。</summary>
public sealed record RuleIssue(string RuleId, string Message, bool IsError)
{
    public override string ToString() => $"[{(IsError ? "错误" : "警告")}] {RuleId}：{Message}";
}

/// <summary>导入操作的结果汇总。</summary>
public sealed class ImportResult
{
    public int Added { get; set; }
    public int Updated { get; set; }
    public int SkippedDuplicates { get; set; }
    public int Rejected { get; set; }
    public List<RuleIssue> Issues { get; } = new();
    public List<string> Warnings { get; } = new();

    public bool Success => Rejected == 0;
    public int Total => Added + Updated + SkippedDuplicates + Rejected;

    public string Summary =>
        $"新增 {Added}，更新 {Updated}，跳过重复 {SkippedDuplicates}，拒绝 {Rejected}" +
        (Issues.Count > 0 ? $"，问题 {Issues.Count} 条" : "");
}

/// <summary>特征库统计。</summary>
public sealed class SignatureStatistics
{
    public int Total { get; set; }
    public int Enabled { get; set; }
    public Dictionary<SignatureKind, int> ByKind { get; set; } = new();
    public Dictionary<ThreatSeverity, int> BySeverity { get; set; } = new();
    public Dictionary<string, int> BySource { get; set; } = new();
    public int DuplicateGroups { get; set; }

    public string Describe()
    {
        var kinds = string.Join("，", ByKind.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key} {kv.Value}"));
        var sev = string.Join("，", BySeverity.OrderBy(kv => kv.Key).Select(kv => $"{kv.Key} {kv.Value}"));
        var src = string.Join("，", BySource.Where(kv => kv.Key.Length > 0)
            .OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value}"));
        return $"共 {Total} 条（启用 {Enabled}）｜按类型：{kinds}｜按级别：{sev}｜按来源：{src}｜重复组：{DuplicateGroups}";
    }
}

/// <summary>
/// 规则校验器：在入库前检查规则的合法性。
/// 校验不通过的规则会被拒绝，避免坏规则导致运行时异常或漏检/误报。
/// </summary>
public static class SignatureValidator
{
    private static readonly System.Text.RegularExpressions.Regex Sha256Regex =
        new("^[0-9a-fA-F]{64}$", System.Text.RegularExpressions.RegexOptions.Compiled);

    public static List<RuleIssue> Validate(SignatureRule rule)
    {
        var issues = new List<RuleIssue>();
        var id = string.IsNullOrWhiteSpace(rule.Id) ? "<无 ID>" : rule.Id;

        if (string.IsNullOrWhiteSpace(rule.Id))
        {
            issues.Add(new RuleIssue(id, "规则 ID 不能为空", true));
        }

        if (string.IsNullOrWhiteSpace(rule.Name))
        {
            issues.Add(new RuleIssue(id, "规则名称不能为空", false));
        }

        if (string.IsNullOrWhiteSpace(rule.Pattern))
        {
            issues.Add(new RuleIssue(id, "匹配模式不能为空", true));
            return issues;
        }

        switch (rule.Kind)
        {
            case SignatureKind.Sha256:
                if (!Sha256Regex.IsMatch(rule.Pattern.Trim()))
                {
                    issues.Add(new RuleIssue(id, "SHA-256 必须是 64 位十六进制", true));
                }
                break;

            case SignatureKind.HexPattern:
                var hexChars = rule.Pattern.Where(Uri.IsHexDigit).Count();
                if (hexChars == 0)
                {
                    issues.Add(new RuleIssue(id, "十六进制模式不含任何十六进制字符", true));
                }
                else if (hexChars % 2 != 0)
                {
                    issues.Add(new RuleIssue(id, "十六进制模式长度必须为偶数", true));
                }
                else if (hexChars < 8)
                {
                    issues.Add(new RuleIssue(id, "十六进制模式过短（少于 4 字节），极易误报", false));
                }
                break;

            case SignatureKind.TextPattern:
                if (rule.Pattern.Length < 4)
                {
                    issues.Add(new RuleIssue(id, "文本模式过短（少于 4 字符），极易误报", false));
                }
                break;

            case SignatureKind.Regex:
                try
                {
                    _ = new System.Text.RegularExpressions.Regex(rule.Pattern,
                        System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromMilliseconds(100));
                }
                catch (ArgumentException ex)
                {
                    issues.Add(new RuleIssue(id, "正则表达式无效：" + ex.Message, true));
                }
                break;

            case SignatureKind.Yara:
                var parse = YaraParser.Parse(rule.YaraSource ?? rule.Pattern);
                if (parse.Rules.Count == 0)
                {
                    issues.Add(new RuleIssue(id,
                        "YARA 规则无法解析：" + string.Join("；", parse.Warnings), true));
                }
                foreach (var warning in parse.Warnings)
                {
                    issues.Add(new RuleIssue(id, "YARA：" + warning, false));
                }

                // 关键：使用了本实现不支持的构造时必须**拒绝**，不能入库。
                // 否则规则会"导入成功但永远不命中"（条件求值器保守返回 false），
                // 表面上库里有这条规则、实际完全失效——这是最危险的静默失败。
                foreach (var yaraRule in parse.Rules)
                {
                    var unsupported = YaraParser.FindUnsupportedFeatures(yaraRule);
                    if (unsupported.Count > 0)
                    {
                        issues.Add(new RuleIssue(id,
                            "YARA 使用了不支持的构造，已拒绝（否则会静默失效）：" +
                            string.Join("、", unsupported.Distinct()), true));
                    }
                }
                break;
        }

        return issues;
    }

    public static bool IsValid(SignatureRule rule) => !Validate(rule).Any(i => i.IsError);
}
