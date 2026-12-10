using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 在流式分块读取过程中累积“哪些字节模式已经命中”。
/// 用于 YARA 规则：字符串命中状态需要跨块累积，最后才交给 condition 求值。
///
/// 内存占用只与“规则数量 × 字符串数量”有关，与文件大小无关。
/// </summary>
public sealed class PatternHitTracker
{
    private readonly List<(string Id, byte[] Pattern, bool NoCase)> _patterns = new();
    private readonly Dictionary<string, bool> _hits = new(StringComparer.Ordinal);

    public IReadOnlyDictionary<string, bool> Hits => _hits;

    public int LongestPatternLength { get; private set; }

    /// <summary>注册一个待追踪的字节模式；id 相同则合并（同一 YARA 字符串的多个变体）。</summary>
    public void Add(string id, byte[] pattern)
    {
        if (string.IsNullOrEmpty(id) || pattern.Length == 0)
        {
            return;
        }

        _patterns.Add((id, pattern, false));
        _hits.TryAdd(id, false);
        if (pattern.Length > LongestPatternLength)
        {
            LongestPatternLength = pattern.Length;
        }
    }

    /// <summary>用一块数据（含跨块重叠区）更新命中状态。</summary>
    public void Feed(ReadOnlySpan<byte> chunk)
    {
        for (var i = 0; i < _patterns.Count; i++)
        {
            var (id, pattern, _) = _patterns[i];
            if (_hits[id])
            {
                continue; // 已命中，无需重复扫描
            }

            if (chunk.IndexOf(pattern) >= 0)
            {
                _hits[id] = true;
            }
        }
    }

    /// <summary>所有已注册的字符串是否都已命中（用于提前结束扫描的优化判断）。</summary>
    public bool AllHit => _hits.Count > 0 && _hits.Values.All(v => v);

    public bool HasAnyHit => _hits.Values.Any(v => v);

    /// <summary>由外部（正则匹配）标记某个字符串命中。</summary>
    public void SetHit(string id)
    {
        if (_hits.ContainsKey(id))
        {
            _hits[id] = true;
        }
        else
        {
            _hits[id] = true;
        }
    }
}

/// <summary>一条 YARA 规则编译后的匹配器：负责喂数据并在最后求值 condition。</summary>
public sealed class CompiledYaraRule
{
    private readonly YaraRule _rule;
    private readonly PatternHitTracker _tracker = new();
    private readonly List<(string Id, System.Text.RegularExpressions.Regex Regex)> _regexes = new();

    public SignatureRule Signature { get; }
    public YaraRule Rule => _rule;

    /// <summary>用于计算分块重叠长度的最长字面模式。</summary>
    public int LongestPatternLength => _tracker.LongestPatternLength;

    private CompiledYaraRule(SignatureRule signature, YaraRule rule)
    {
        Signature = signature;
        _rule = rule;
    }

    /// <summary>编译一条 YARA 规则；无法编译（无可用字符串等）时返回 null。</summary>
    public static CompiledYaraRule? Compile(SignatureRule signature, List<string>? warnings = null)
    {
        var parse = YaraParser.Parse(signature.YaraSource ?? signature.Pattern);
        if (parse.Rules.Count == 0)
        {
            warnings?.Add($"规则 {signature.Id} 无法解析：" + string.Join("; ", parse.Warnings));
            return null;
        }

        // 多条 rule 时只取第一条（ToSignatureRule 已按单条转换）。
        var yara = parse.Rules[0];
        var compiled = new CompiledYaraRule(signature, yara);

        foreach (var s in yara.Strings)
        {
            if (s.Kind == YaraStringKind.Regex)
            {
                try
                {
                    var options = System.Text.RegularExpressions.RegexOptions.None;
                    if (s.NoCase)
                    {
                        options |= System.Text.RegularExpressions.RegexOptions.IgnoreCase;
                    }
                    compiled._regexes.Add((s.Identifier,
                        new System.Text.RegularExpressions.Regex(s.Text, options, TimeSpan.FromMilliseconds(250))));
                }
                catch (ArgumentException ex)
                {
                    warnings?.Add($"规则 {signature.Id} 的正则 {s.Identifier} 无效：{ex.Message}");
                }
                continue;
            }

            // 含通配符（??）的十六进制串：必须用正则匹配，不能退化成字面字节匹配。
            if (s.Kind == YaraStringKind.Hex && s.Wildcards.Any(w => w))
            {
                var pattern = BuildWildcardRegex(s);
                if (pattern is not null)
                {
                    try
                    {
                        compiled._regexes.Add((s.Identifier,
                            new System.Text.RegularExpressions.Regex(pattern,
                                System.Text.RegularExpressions.RegexOptions.Singleline,
                                TimeSpan.FromMilliseconds(250))));
                        continue; // 已用正则处理，跳过字面字节
                    }
                    catch (ArgumentException)
                    {
                        warnings?.Add($"规则 {signature.Id} 的通配十六进制 {s.Identifier} 无法转换，已按字面字节匹配。");
                    }
                }
            }

            foreach (var variant in s.Variants.Count > 0 ? s.Variants : new List<byte[]> { s.Bytes })
            {
                compiled._tracker.Add(s.Identifier, variant);
            }
        }

        return compiled;
    }

    /// <summary>
    /// 把带通配符的十六进制串转成正则：?? 变成任意一字节。
    /// 注意：必须允许在文件任意位置出现，因此不加锚点；用 Singleline 让 "." 也匹配换行。
    /// </summary>
    private static string? BuildWildcardRegex(YaraString s)
    {
        if (s.Bytes.Length == 0)
        {
            return null;
        }

        var sb = new System.Text.StringBuilder();
        for (var i = 0; i < s.Bytes.Length; i++)
        {
            sb.Append(s.Wildcards[i] ? "[\\s\\S]" : $"\\x{s.Bytes[i]:X2}");
        }

        return sb.ToString();
    }

    public void FeedChunk(ReadOnlySpan<byte> chunk) => _tracker.Feed(chunk);

    /// <summary>是否需要整份文本（存在正则字符串时）。</summary>
    public bool NeedsFullText => _regexes.Count > 0;

    /// <summary>用完整文本补做正则匹配（仅当 NeedsFullText）。</summary>
    public void FeedFullText(string text)
    {
        foreach (var (id, regex) in _regexes)
        {
            if (_tracker.Hits.TryGetValue(id, out var hit) && hit)
            {
                continue;
            }

            try
            {
                if (regex.IsMatch(text))
                {
                    _tracker.SetHit(id);
                }
            }
            catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
            {
                // 超时按不命中处理
            }
        }
    }
    /// <summary>求值 condition，返回是否命中。</summary>
    public bool Matches(long fileSize) =>
        YaraConditionEvaluator.Evaluate(_rule.Condition, _tracker.Hits, new YaraScanContext(fileSize));
}
