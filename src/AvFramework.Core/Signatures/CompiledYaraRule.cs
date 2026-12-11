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
    /// <summary>
    /// 单个正则的匹配超时。二进制数据容易触发灾难性回溯，
    /// 超时必须足够短，否则上百个正则同时超时会让一次扫描卡到不可用。
    /// </summary>
    public static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(25);

    private readonly YaraRule _rule;
    private readonly List<(string Id, System.Text.RegularExpressions.Regex Regex)> _regexes = new();

    /// <summary>编译后收集的字面字节模式（模板不可变部分）。</summary>
    private readonly List<(string Id, byte[] Pattern)> _patterns = new();

    public SignatureRule Signature { get; }
    public YaraRule Rule => _rule;

    /// <summary>模板中最长字面模式的长度（用于计算分块重叠，与扫描状态无关）。</summary>
    public int LongestPatternLength { get; private set; }

    /// <summary>该规则包含的正则表达式数量（诊断/性能分析用）。</summary>
    public int RegexCount => _regexes.Count;

    /// <summary>该规则包含的字面字节模式数量（诊断/性能分析用）。</summary>
    public int PatternCount => _patterns.Count;

    private CompiledYaraRule(SignatureRule signature, YaraRule rule)
    {
        Signature = signature;
        _rule = rule;
    }

    /// <summary>
    /// 编译缓存：YARA 解析与正则构造的代价很高（数百条规则时是毫秒到秒级）。
    /// 规则在扫描期间不变，必须**只编译一次**并跨文件复用，否则每扫一个文件都重新解析
    /// 全部规则，性能会随规则数线性崩溃（实测 803 条规则时单文件扫描数分钟无响应）。
    ///
    /// 键为规则 ID + 内容指纹，规则内容变化后会自然失效。
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, CompiledYaraRule?> Cache = new();

    /// <summary>带缓存的编译入口。返回的实例可跨文件复用（命中状态见 <see cref="NewSession"/>）。</summary>
    public static CompiledYaraRule? CompileCached(SignatureRule signature)
    {
        var key = signature.Id + "\u0001" + signature.DedupKey;
        return Cache.GetOrAdd(key, _ => Compile(signature));
    }

    /// <summary>清空编译缓存（特征库重载后调用）。</summary>
    public static void ClearCache() => Cache.Clear();

    /// <summary>当前缓存条目数（用于诊断）。</summary>
    public static int CacheCount => Cache.Count;

    /// <summary>
    /// 为**一次文件扫描**创建独立的匹配会话。
    /// 缓存中的 CompiledYaraRule 是可复用的不可变模板；命中状态必须挂在会话上，
    /// 否则并发/连续扫描会互相污染（上一个文件的命中被当成这个文件的命中）。
    /// </summary>
    public YaraMatchSession NewSession() => new(this);

    /// <summary>模板内部暴露：所有字面字节模式（供会话初始化）。</summary>
    internal IReadOnlyList<(string Id, byte[] Pattern)> Patterns => _patterns;

    internal IReadOnlyList<(string Id, System.Text.RegularExpressions.Regex Regex)> Regexes => _regexes;

    internal YaraRule Template => _rule;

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
                    // 超时必须短：二进制数据极易触发正则灾难性回溯。
                    // 实测 971 个正则 × 250ms 超时 ≈ 243 秒，会让单次扫描卡到不可用；
                    // 缩短到 25ms 后即使全部超时也只有约 24 秒，且绝大多数正则本身很快。
                    compiled._regexes.Add((s.Identifier,
                        new System.Text.RegularExpressions.Regex(s.Text, options, RegexTimeout)));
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
                                RegexTimeout)));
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
                compiled._patterns.Add((s.Identifier, variant));
                if (variant.Length > compiled.LongestPatternLength)
                {
                    compiled.LongestPatternLength = variant.Length;
                }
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
}
