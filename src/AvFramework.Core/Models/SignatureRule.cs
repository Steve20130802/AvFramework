namespace AvFramework.Core.Models;

/// <summary>
/// 一条特征规则。除匹配所需的 Kind/Pattern 外，还带有用于“特征库管理”的元数据：
/// 版本、来源、作者、标签等，便于导入导出、去重与审计。
/// </summary>
public sealed class SignatureRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Medium;
    public SignatureKind Kind { get; set; }
    public string Pattern { get; set; } = "";
    public bool Enabled { get; set; } = true;

    // ---------- 特征库管理元数据 ----------

    /// <summary>规则来源，例如 "builtin" / "eicar" / "community-yara" / "extractor"。</summary>
    public string Source { get; set; } = "";

    /// <summary>作者或维护者。</summary>
    public string Author { get; set; } = "";

    /// <summary>威胁家族/分类标签，便于按类过滤与统计。</summary>
    public List<string> Tags { get; set; } = new();

    /// <summary>规则入库时间，用于版本管理与审计。</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.Now;

    /// <summary>
    /// YARA 规则原文（仅当 Kind 为 <see cref="SignatureKind.Yara"/> 时有效），
    /// 便于导出回 .yar 与人工审阅。
    /// </summary>
    public string? YaraSource { get; set; }

    public string SeverityText => Severity.ToString();
    public string KindText => Kind.ToString();
    public string EnabledText => Enabled ? "启用" : "停用";
    public string PatternShort => Pattern.Length <= 56 ? Pattern : Pattern[..56] + "...";
    public string TagsText => Tags.Count == 0 ? "" : string.Join(", ", Tags);

    /// <summary>内容指纹：同类规则的 Pattern（忽略大小写与空白差异）相同即视为重复。</summary>
    public string DedupKey => $"{Kind}\u0001{NormalizePattern()}";

    private string NormalizePattern()
    {
        // 十六进制与哈希忽略空白与大小写；文本与正则保留原文（大小写可能有意义）。
        return Kind switch
        {
            SignatureKind.Sha256 => Pattern.Trim().ToLowerInvariant(),
            SignatureKind.HexPattern => new string(Pattern.Where(Uri.IsHexDigit).ToArray()).ToLowerInvariant(),
            SignatureKind.Yara => CollapseWhitespace(Pattern).ToLowerInvariant(),
            _ => Pattern
        };
    }

    private static string CollapseWhitespace(string text)
    {
        var sb = new System.Text.StringBuilder(text.Length);
        var lastWasSpace = false;
        foreach (var c in text)
        {
            if (char.IsWhiteSpace(c))
            {
                if (!lastWasSpace)
                {
                    sb.Append(' ');
                }
                lastWasSpace = true;
            }
            else
            {
                sb.Append(c);
                lastWasSpace = false;
            }
        }
        return sb.ToString().Trim();
    }

    public SignatureRule Clone() => new()
    {
        Id = Id,
        Name = Name,
        Description = Description,
        Severity = Severity,
        Kind = Kind,
        Pattern = Pattern,
        Enabled = Enabled,
        Source = Source,
        Author = Author,
        Tags = new List<string>(Tags),
        CreatedAt = CreatedAt,
        YaraSource = YaraSource
    };
}
