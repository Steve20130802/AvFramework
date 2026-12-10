using System.Text;
using System.Text.RegularExpressions;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 特征匹配器。支持 SHA-256、十六进制字节序列、文本片段、正则四种规则。
/// 只负责“规则匹配”，不负责病毒家族判定；真正的判定策略可通过 IFileAnalyzer 扩展。
/// </summary>
public static class SignatureMatcher
{
    public static Detection? Match(
        string filePath,
        byte[] data,
        string sha256Hex,
        IReadOnlyList<SignatureRule> rules,
        long fileSize)
    {
        foreach (var rule in rules)
        {
            if (!rule.Enabled || string.IsNullOrWhiteSpace(rule.Pattern))
            {
                continue;
            }

            string? detail = null;

            switch (rule.Kind)
            {
                case SignatureKind.Sha256:
                    if (string.Equals(rule.Pattern.Trim(), sha256Hex, StringComparison.OrdinalIgnoreCase))
                    {
                        detail = "SHA-256 哈希命中";
                    }
                    break;

                case SignatureKind.HexPattern:
                {
                    var pattern = ParseHex(rule.Pattern);
                    if (pattern is { Length: > 0 })
                    {
                        var offset = data.AsSpan().IndexOf(pattern);
                        if (offset >= 0)
                        {
                            detail = $"字节序列命中（偏移 {offset}）";
                        }
                    }
                    break;
                }

                case SignatureKind.TextPattern:
                {
                    var pattern = Encoding.UTF8.GetBytes(rule.Pattern);
                    var offset = pattern.Length == 0 ? -1 : data.AsSpan().IndexOf(pattern);
                    if (offset >= 0)
                    {
                        detail = $"文本片段命中（偏移 {offset}）";
                    }
                    break;
                }

                case SignatureKind.Regex:
                {
                    // 正则只处理中小文件，避免对超大二进制做字符串化带来性能问题。
                    if (data.Length <= 8 * 1024 * 1024)
                    {
                        try
                        {
                            var text = Encoding.UTF8.GetString(data);
                            if (Regex.IsMatch(text, rule.Pattern, RegexOptions.CultureInvariant,
                                    TimeSpan.FromMilliseconds(250)))
                            {
                                detail = "正则表达式命中";
                            }
                        }
                        catch (RegexMatchTimeoutException)
                        {
                            // 正则超时视为不命中。
                        }
                        catch (ArgumentException)
                        {
                            // 非法正则视为不命中。
                        }
                    }
                    break;
                }
            }

            if (detail is not null)
            {
                return new Detection
                {
                    FilePath = filePath,
                    FileSize = fileSize,
                    Sha256 = sha256Hex,
                    RuleId = rule.Id,
                    RuleName = rule.Name,
                    Description = rule.Description,
                    Severity = rule.Severity,
                    MatchDetail = detail,
                    DetectedAt = DateTimeOffset.Now
                };
            }
        }

        return null;
    }

    private static byte[]? ParseHex(string pattern)
    {
        var chars = pattern.Where(Uri.IsHexDigit).ToArray();
        if (chars.Length == 0 || chars.Length % 2 != 0)
        {
            return null;
        }

        var bytes = new byte[chars.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] = Convert.ToByte(new string(chars, i * 2, 2), 16);
        }

        return bytes;
    }
}
