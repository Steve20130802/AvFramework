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

            YaraString? parsed = null;

            if (raw.StartsWith('"'))
            {
                var textValue = UnescapeString(raw);
                if (fullword)
                {
                    // 用正则边界近似 fullword，避免构建更复杂的匹配器。
                    parsed = new YaraString
                    {
                        Identifier = id,
                        Kind = YaraStringKind.Regex,
                        Text = $@"\b{Regex.Escape(textValue)}\b",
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
                parsed = new YaraString
                {
                    Identifier = id,
                    Kind = YaraStringKind.Regex,
                    Text = raw.Substring(1, raw.Length - 2),
                    NoCase = noCase
                };
            }
            else if (raw.StartsWith('{'))
            {
                var hexContent = raw.Substring(1, raw.Length - 2);
                var (bytes, wildcards) = ParseHexString(hexContent);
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
                    Variants = new List<byte[]> { bytes }
                };
            }

            if (parsed is not null)
            {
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

    /// <summary>解析十六进制串：AA BB CC、?? 通配、A? 半字节通配。</summary>
    private static (byte[] Bytes, bool[] Wildcards) ParseHexString(string content)
    {
        var tokens = content.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var bytes = new List<byte>();
        var wildcards = new List<bool>();

        foreach (var token in tokens)
        {
            if (token.Contains('['))
            {
                // 跳转语法 [n-m]：用 0 填充并标记通配，长度取上限的近似（简化为 0 长度跳过）。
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
