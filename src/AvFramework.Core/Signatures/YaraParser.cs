using System.Text;
using System.Text.RegularExpressions;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>单条 YARA 规则解析后的结果。</summary>
public sealed class YaraRule
{
    public string Name { get; init; } = "";
    public List<string> Tags { get; init; } = new();
    public Dictionary<string, string> Meta { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public List<YaraString> Strings { get; init; } = new();

    /// <summary>condition 原文，由 <see cref="YaraConditionEvaluator"/> 解释执行。</summary>
    public string Condition { get; init; } = "";

    public string Source { get; init; } = "";
}

/// <summary>YARA strings 段中的一个字符串定义。</summary>
public sealed class YaraString
{
    public string Identifier { get; init; } = "";
    public YaraStringKind Kind { get; init; }

    /// <summary>文本字符串的明文，或正则的表达式原文。</summary>
    public string Text { get; init; } = "";

    /// <summary>十六进制字符串解析后的字节与通配掩码（true 表示该位置任意）。</summary>
    public byte[] Bytes { get; init; } = Array.Empty<byte>();
    public bool[] Wildcards { get; init; } = Array.Empty<bool>();

    public bool NoCase { get; init; }
    public bool Wide { get; init; }
    public bool Ascii { get; init; } = true;

    /// <summary>全部可选匹配形态（ascii / wide 可同时出现）。</summary>
    public IReadOnlyList<byte[]> Variants { get; init; } = Array.Empty<byte[]>();

    /// <summary>
    /// 该字符串使用了本实现**不支持**的构造（如十六进制跳转 [n-m]、交替 (A|B)、
    /// 半字节通配 9?、xor 修饰符）。非空表示必须拒绝整条规则，
    /// 否则这些构造会被静默丢弃而造成漏检或误报。
    /// </summary>
    public List<string> Unsupported { get; set; } = new();
}

public enum YaraStringKind
{
    Text,
    Hex,
    Regex
}

/// <summary>
/// YARA 规则语法解析器（内置子集）。
///
/// 支持：
///   rule NAME [: tag1 tag2] { meta: ... strings: $a = "text" / { AA BB } / /regex/ with modifiers
///                             condition: ... }
/// 支持的修饰符：nocase / wide / ascii / fullword / xor(略，解析时忽略并记录警告)
///
/// 不支持的 YARA 特性（遇到时给出明确的警告而不是静默出错）：
///   模块导入（import "pe"）、复杂跳转 [n-m]、正则高级语法、of them 等复杂条件语法。
/// </summary>
public static class YaraParser
{
    private static readonly Regex RuleStart = new(
        @"\brule\s+(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*(?<tags>[A-Za-z0-9_\s]+?))?\s*\{",
        RegexOptions.Compiled);

    public sealed record ParseResult(List<YaraRule> Rules, List<string> Warnings);

    /// <summary>解析一个或多个 YARA 规则文本。</summary>
    public static ParseResult Parse(string source)
    {
        var warnings = new List<string>();
        var rules = new List<YaraRule>();

        if (string.IsNullOrWhiteSpace(source))
        {
            return new ParseResult(rules, warnings);
        }

        // 先去掉注释，避免注释里的 rule {...} 造成误判。
        var cleaned = StripComments(source);

        foreach (Match m in RuleStart.Matches(cleaned))
        {
            var name = m.Groups["name"].Value;
            var tags = m.Groups["tags"].Success
                ? m.Groups["tags"].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList()
                : new List<string>();

            // 找到与之匹配的右花括号（规则体内部可以有嵌套花括号，如十六进制串误写或字符串内容）。
            var bodyStart = m.Index + m.Length;
            var bodyEnd = FindMatchingBrace(cleaned, bodyStart - 1);
            if (bodyEnd < 0)
            {
                warnings.Add($"规则 {name} 缺少匹配的右花括号，已跳过。");
                continue;
            }

            var body = cleaned.Substring(bodyStart, bodyEnd - bodyStart);
            var rule = ParseRuleBody(name, tags, body, cleaned.Substring(m.Index, bodyEnd - m.Index + 1), warnings);
            if (rule is not null)
            {
                rules.Add(rule);
            }
        }

        if (rules.Count == 0 && warnings.Count == 0)
        {
            warnings.Add("未找到任何 rule 定义；请确认文本是 YARA 规则语法。");
        }

        return new ParseResult(rules, warnings);
    }

    /// <summary>
    /// 列出这条 YARA 规则中**本实现无法正确处理**的构造。
    ///
    /// 为什么必须显式拒绝而不是"尽力而为"：条件求值器遇到不认识的语法会保守返回 false，
    /// 于是规则会"导入成功但永远不命中"——表面上库里有这条规则，实际上完全失效。
    /// 这种静默失效比直接报错危险得多，因此导入期必须把它们识别出来并拒绝。
    /// </summary>
    public static List<string> FindUnsupportedFeatures(YaraRule rule)
    {
        var list = new List<string>();

        foreach (var s in rule.Strings)
        {
            foreach (var u in s.Unsupported)
            {
                if (!list.Contains(u))
                {
                    list.Add(u);
                }
            }
        }

        var condition = rule.Condition ?? "";

        // 模块引用（pe./elf./math. 等）
        if (Regex.IsMatch(condition, @"\b(pe|elf|math|hash|magic|dotnet)\s*\.", RegexOptions.IgnoreCase))
        {
            list.Add("模块引用（如 pe.*）");
        }

        // 读文件内容的内建函数
        if (Regex.IsMatch(condition, @"\b(uint8|uint16|uint32|int8|int16|int32)\s*\(", RegexOptions.IgnoreCase))
        {
            list.Add("内建函数 uintN()/intN()");
        }

        // 入口点
        if (Regex.IsMatch(condition, @"\bentrypoint\b", RegexOptions.IgnoreCase))
        {
            list.Add("entrypoint");
        }

        // 字符串偏移/计数/定点匹配：@a、#a、$a at
        if (Regex.IsMatch(condition, @"[@#]\s*[A-Za-z0-9_]"))
        {
            list.Add("字符串偏移/计数（@a、#a）");
        }

        if (Regex.IsMatch(condition, @"\$(?:[A-Za-z0-9_]*)\s+at\b", RegexOptions.IgnoreCase))
        {
            list.Add("定点匹配（$a at ...）");
        }

        // for 循环
        if (Regex.IsMatch(condition, @"\bfor\b", RegexOptions.IgnoreCase))
        {
            list.Add("for 循环");
        }

        return list;
    }

    /// <summary>把解析后的 YARA 规则转成本框架的特征规则。</summary>
    public static SignatureRule ToSignatureRule(YaraRule yara, ThreatSeverity severity = ThreatSeverity.Medium)
    {
        var description = yara.Meta.TryGetValue("description", out var d) ? d : "";
        var source = yara.Meta.TryGetValue("reference", out var r) ? r : "";

        return new SignatureRule
        {
            Id = "YARA-" + yara.Name,
            Name = yara.Name,
            Description = description,
            Severity = severity,
            Kind = SignatureKind.Yara,
            Pattern = yara.Source,
            Enabled = true,
            Source = string.IsNullOrEmpty(source) ? "yara" : source,
            Author = yara.Meta.TryGetValue("author", out var a) ? a : "",
            Tags = yara.Tags.ToList(),
            YaraSource = yara.Source
        };
    }

    private static YaraRule? ParseRuleBody(
        string name,
        List<string> tags,
        string body,
        string fullSource,
        List<string> warnings)
    {
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var strings = new List<YaraString>();
        var condition = "";

        var sections = SplitSections(body);

        if (sections.TryGetValue("meta", out var metaText))
        {
            foreach (Match m in Regex.Matches(metaText, @"(\w+)\s*=\s*(""(?:[^""\\]|\\.)*""|/[^/]*/|-?\d+|true|false)\s*$",
                         RegexOptions.Multiline))
            {
                meta[m.Groups[1].Value] = m.Groups[2].Value.Trim('"');
            }
        }

        if (sections.TryGetValue("strings", out var stringsText))
        {
            strings.AddRange(ParseStrings(stringsText, name, warnings));
        }

        if (sections.TryGetValue("condition", out var conditionText))
        {
            condition = conditionText.Trim();
        }
        else
        {
            warnings.Add($"规则 {name} 没有 condition 段，已跳过。");
            return null;
        }

        if (strings.Count == 0 && !Regex.IsMatch(condition, @"\bfilesize\b|\bentrypoint\b",
                RegexOptions.IgnoreCase))
        {
            warnings.Add($"规则 {name} 没有可用的字符串且条件不依赖文件属性，已跳过。");
            return null;
        }

        return new YaraRule
        {
            Name = name,
            Tags = tags,
            Meta = meta,
            Strings = strings,
            Condition = condition,
            Source = fullSource.Trim()
        };
    }

    /// <summary>按 meta:/strings:/condition: 切段。</summary>
    private static Dictionary<string, string> SplitSections(string body)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var matches = Regex.Matches(body, @"(^|\s)(meta|strings|condition)\s*:", RegexOptions.Multiline);

        for (var i = 0; i < matches.Count; i++)
        {
            var key = matches[i].Groups[2].Value;
            var start = matches[i].Index + matches[i].Length;
            var end = i + 1 < matches.Count ? matches[i + 1].Index : body.Length;
            result[key] = body.Substring(start, end - start);
        }

        return result;
    }

    private static IEnumerable<YaraString> ParseStrings(string text, string ruleName, List<string> warnings)
    {
        // 逐个匹配 $id = <内容> <修饰符>
        var pattern = new Regex(
            @"(?<id>\$[A-Za-z0-9_]*)\s*=\s*(?<body>""(?:[^""\\]|\\.)*""|/\*.*?\*/|\{(?:[^}]|\}(?!\s*$))*?\}|/(?:[^/\\]|\\.)*/)\s*(?<mods>[A-Za-z\s]+)?",
            RegexOptions.Singleline | RegexOptions.Compiled);

        foreach (Match m in pattern.Matches(text))
        {
            var id = m.Groups["id"].Value;
            var raw = m.Groups["body"].Value;
            var mods = (m.Groups["mods"].Value ?? "")
                .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.ToLowerInvariant())
                .ToHashSet();

            var noCase = mods.Contains("nocase");
            var wide = mods.Contains("wide");
            var ascii = mods.Contains("ascii") || !wide; // 未显式指定时默认 ascii
            var fullword = mods.Contains("fullword");

            // 本实现无法正确支持的修饰符：必须让规则被拒绝，
            // 否则会按明文匹配一个经过 xor 编码的样本，造成漏检。
            var unsupportedMods = new List<string>();
            if (mods.Contains("xor"))
            {
                unsupportedMods.Add("xor 修饰符");
            }

            // 十六进制串的 fullword 需要字节级边界检查，本实现未支持。
            if (fullword && raw.StartsWith('{'))
            {
                unsupportedMods.Add("十六进制字符串的 fullword 修饰符");
            }

            YaraString? parsed = null;

            if (raw.StartsWith('"'))
            {
                var textValue = UnescapeString(raw);
                if (fullword)
                {
                    // YARA 的 fullword 语义：前后都不能是**字母数字**（文档未包含下划线）。
                    //
                    // 这里原先用 \b（单词边界）近似，会漏检**首尾是标点**的签名——
                    // 而 webshell 规则绝大多数正是这种形态（如 "<?php"、"eval("、"$_POST["），
                    // 因为 \b 要求相邻字符是单词字符，标点边界不成立，导致这些规则永远不命中。
                    // 正确做法是用否定环视精确表达"前后不是字母数字"。
                    parsed = new YaraString
                    {
                        Identifier = id,
                        Kind = YaraStringKind.Regex,
                        Text = $@"(?<![A-Za-z0-9]){Regex.Escape(textValue)}(?![A-Za-z0-9])",
                        NoCase = noCase
                    };
                }
                else
                {
                    var variants = new List<byte[]>();
                    if (ascii)
                    {
                        // nocase 需要同时匹配原样与大小写互换两种形态；
                        // 用“多变体”近似实现（逐字节大小写互换），覆盖绝大多数实际写法。
                        variants.Add(Encoding.UTF8.GetBytes(textValue));
                        if (noCase)
                        {
                            foreach (var v in BuildCaseVariants(textValue))
                            {
                                variants.Add(v);
                            }
                        }
                    }
                    if (wide)
                    {
                        variants.Add(BuildWideVariant(textValue));
                    }

                    parsed = new YaraString
                    {
                        Identifier = id,
                        Kind = YaraStringKind.Text,
                        Text = textValue,
                        NoCase = noCase,
                        Wide = wide,
                        Ascii = ascii,
                        Variants = variants
                            .Where(v => v.Length > 0)
                            .GroupBy(v => Convert.ToHexString(v))
                            .Select(g => g.First())
                            .ToList()
                    };
                }
            }
            else if (raw.StartsWith('/'))
            {
                var regexSource = raw.Substring(1, raw.Length - 2);

                // 正则字符串同样要应用 fullword 修饰符。
                // 此前完全忽略了它——这正是 "Big_Numbers" 一类规则在 gdi32.dll 上
                // 把长串十六进制字符中间截取 20 位而误报的根因。
                var unsupportedRegex = new List<string>();
                if (fullword)
                {
                    if (regexSource.Contains('^') || regexSource.Contains('$'))
                    {
                        // 含锚点时再包一层环视会改变原语义，无法安全近似。
                        unsupportedRegex.Add("正则 fullword 与 ^/$ 锚点组合");
                    }
                    else
                    {
                        regexSource = $@"(?<![A-Za-z0-9])(?:{regexSource})(?![A-Za-z0-9])";
                    }
                }

                parsed = new YaraString
                {
                    Identifier = id,
                    Kind = YaraStringKind.Regex,
                    Text = regexSource,
                    NoCase = noCase,
                    Unsupported = unsupportedRegex
                };
            }
            else if (raw.StartsWith('{'))
            {
                var hexContent = raw.Substring(1, raw.Length - 2);
                var unsupportedHex = new List<string>();
                var (bytes, wildcards) = ParseHexString(hexContent, unsupportedHex);
                if (bytes.Length == 0)
                {
                    warnings.Add($"规则 {ruleName} 的 {id} 十六进制无效，已忽略。");
                    continue;
                }

                parsed = new YaraString
                {
                    Identifier = id,
                    Kind = YaraStringKind.Hex,
                    Bytes = bytes,
                    Wildcards = wildcards,
                    Variants = new List<byte[]> { bytes },
                    Unsupported = unsupportedHex.Concat(unsupportedMods).ToList()
                };
            }

            if (parsed is not null)
            {
                foreach (var u in unsupportedMods)
                {
                    if (!parsed.Unsupported.Contains(u))
                    {
                        parsed.Unsupported.Add(u);
                    }
                }

                yield return parsed;
            }
        }
    }

    /// <summary>UTF-16LE 宽字符表示。</summary>
    private static byte[] BuildWideVariant(string text)
    {
        var bytes = new byte[text.Length * 2];
        for (var i = 0; i < text.Length; i++)
        {
            bytes[i * 2] = (byte)text[i];
            bytes[i * 2 + 1] = 0;
        }

        return bytes;
    }

    /// <summary>
    /// 生成“大小写互换”的变体，用于近似 nocase 匹配。
    /// 对每个字母分别尝试大写/小写，取交集过大会导致变体爆炸，故这里只生成
    /// 全大写与全小写两种最常见形态。
    /// </summary>
    private static IEnumerable<byte[]> BuildCaseVariants(string text)
    {
        var upper = text.ToUpperInvariant();
        var lower = text.ToLowerInvariant();

        if (!string.Equals(upper, text, StringComparison.Ordinal))
        {
            yield return Encoding.UTF8.GetBytes(upper);
        }

        if (!string.Equals(lower, text, StringComparison.Ordinal))
        {
            yield return Encoding.UTF8.GetBytes(lower);
        }
    }

    /// <summary>
    /// 解析十六进制串：AA BB CC、?? 通配。
    ///
    /// 本实现**不支持**跳转 [n-m]、交替 (A|B|C)、半字节通配 9? / ?9。
    /// 这些构造无法用"连续字节 + 全字节通配"表达，若静默跳过会造成
    /// 字节序列被拼接错位——既漏检真实样本，也可能在无关文件上误报。
    /// 因此这里把它们记入 <paramref name="unsupported"/>，由调用方拒绝整条规则。
    /// </summary>
    private static (byte[] Bytes, bool[] Wildcards) ParseHexString(string content, List<string> unsupported)
    {
        var tokens = content.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var bytes = new List<byte>();
        var wildcards = new List<bool>();

        foreach (var token in tokens)
        {
            if (token.Contains('[') || token.Contains(']'))
            {
                unsupported.Add("十六进制跳转 [n-m]");
                continue;
            }

            if (token.Contains('(') || token.Contains(')') || token.Contains('|'))
            {
                unsupported.Add("十六进制交替 (A|B)");
                continue;
            }

            if (token.Length == 2)
            {
                if (token == "??")
                {
                    bytes.Add(0);
                    wildcards.Add(true);
                }
                else if (Uri.IsHexDigit(token[0]) && Uri.IsHexDigit(token[1]))
                {
                    bytes.Add(Convert.ToByte(token, 16));
                    wildcards.Add(false);
                }
                else if (token.Contains('?'))
                {
                    // 9? / ?9：半字节通配，本实现无法用整字节掩码表达。
                    unsupported.Add("半字节通配 " + token);
                }
                else
                {
                    unsupported.Add("无法识别的十六进制记号 " + token);
                }
            }
            else if (token.Length > 2 && token.Contains('?'))
            {
                unsupported.Add("半字节通配 " + token);
            }
        }

        return (bytes.ToArray(), wildcards.ToArray());
    }

    private static string UnescapeString(string raw)
    {
        var inner = raw.Substring(1, raw.Length - 2);
        var sb = new StringBuilder(inner.Length);
        for (var i = 0; i < inner.Length; i++)
        {
            if (inner[i] == '\\' && i + 1 < inner.Length)
            {
                i++;
                sb.Append(inner[i] switch
                {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '0' => '\0',
                    '\\' => '\\',
                    '"' => '"',
                    'x' when i + 2 < inner.Length => (char)Convert.ToInt32(inner.Substring(i + 1, 2), 16),
                    _ => inner[i]
                });

                if (inner[i] == 'x')
                {
                    i += 2;
                }
            }
            else
            {
                sb.Append(inner[i]);
            }
        }

        return sb.ToString();
    }

    /// <summary>去掉 // 行注释 与 /* */ 块注释（跳过字符串内部）。</summary>
    private static string StripComments(string source)
    {
        var sb = new StringBuilder(source.Length);
        var inString = false;
        var i = 0;

        while (i < source.Length)
        {
            var c = source[i];
            if (inString)
            {
                sb.Append(c);
                if (c == '\\' && i + 1 < source.Length)
                {
                    sb.Append(source[i + 1]);
                    i += 2;
                    continue;
                }
                if (c == '"')
                {
                    inString = false;
                }
                i++;
                continue;
            }

            if (c == '"')
            {
                inString = true;
                sb.Append(c);
                i++;
                continue;
            }

            if (c == '/' && i + 1 < source.Length && source[i + 1] == '/')
            {
                while (i < source.Length && source[i] != '\n')
                {
                    i++;
                }
                continue;
            }

            if (c == '/' && i + 1 < source.Length && source[i + 1] == '*')
            {
                i += 2;
                while (i + 1 < source.Length && !(source[i] == '*' && source[i + 1] == '/'))
                {
                    i++;
                }
                i += 2;
                continue;
            }

            sb.Append(c);
            i++;
        }

        return sb.ToString();
    }

    private static int FindMatchingBrace(string text, int openIndex)
    {
        var depth = 0;
        var inString = false;
        for (var i = openIndex; i < text.Length; i++)
        {
            var c = text[i];
            if (inString)
            {
                if (c == '\\')
                {
                    i++;
                }
                else if (c == '"')
                {
                    inString = false;
                }
                continue;
            }

            if (c == '"')
            {
                inString = true;
            }
            else if (c == '{')
            {
                depth++;
            }
            else if (c == '}')
            {
                depth--;
                if (depth == 0)
                {
                    return i;
                }
            }
        }

        return -1;
    }
}
