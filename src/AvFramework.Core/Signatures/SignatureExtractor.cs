using System.Security.Cryptography;
using System.Text;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>特征提取的选项。</summary>
public sealed class ExtractionOptions
{
    /// <summary>是否生成整文件 SHA-256 规则（最精确、零误报，但只能精确命中同一文件）。</summary>
    public bool IncludeSha256 { get; set; } = true;

    /// <summary>是否提取可打印字符串作为文本规则。</summary>
    public bool IncludeStrings { get; set; } = true;

    /// <summary>最小字符串长度。</summary>
    public int MinStringLength { get; set; } = 8;

    /// <summary>最多提取多少个字符串规则（避免把大文件变成上千条规则）。</summary>
    public int MaxStrings { get; set; } = 10;

    /// <summary>是否提取 PE 节区特征（PE 文件才有）。</summary>
    public bool IncludePeTraits { get; set; } = true;

    /// <summary>规则的严重级别。</summary>
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Medium;

    /// <summary>规则来源标记。</summary>
    public string Source { get; set; } = "extractor";
}

/// <summary>提取结果。</summary>
public sealed class ExtractionResult
{
    public string FilePath { get; set; } = "";
    public long FileSize { get; set; }
    public string Sha256 { get; set; } = "";
    public bool IsPe { get; set; }
    public string PeInfo { get; set; } = "";
    public List<SignatureRule> Rules { get; } = new();
    public List<string> Notes { get; } = new();
}

/// <summary>
/// 特征提取器：从任意样本文件自动生成检测规则。
///
/// 用途：给一个你**有权分析**的文件（例如自己写的程序、可疑但合法的二进制），
/// 自动产出 SHA-256 哈希规则、可打印字符串规则与 PE 节区特征。
///
/// 安全说明：本工具不获取、不包含任何真实恶意软件；
/// 它只是把用户提供的文件转成规则。请只对你有权处理的文件使用。
/// </summary>
public static class SignatureExtractor
{
    public static ExtractionResult Extract(string filePath, ExtractionOptions? options = null)
    {
        options ??= new ExtractionOptions();

        var info = new FileInfo(filePath);
        if (!info.Exists)
        {
            throw new FileNotFoundException("样本文件不存在", filePath);
        }

        var bytes = File.ReadAllBytes(filePath);
        var sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        var baseName = Path.GetFileNameWithoutExtension(filePath);

        var result = new ExtractionResult
        {
            FilePath = Path.GetFullPath(filePath),
            FileSize = bytes.Length,
            Sha256 = sha256
        };

        // 1) 整文件哈希
        if (options.IncludeSha256)
        {
            result.Rules.Add(new SignatureRule
            {
                Id = "EXTRACT-HASH-" + sha256[..16].ToUpperInvariant(),
                Name = "提取特征：" + baseName + "（整文件哈希）",
                Description = $"由 {Path.GetFileName(filePath)} 提取的 SHA-256 整文件规则（{bytes.Length} 字节）",
                Severity = options.Severity,
                Kind = SignatureKind.Sha256,
                Pattern = sha256,
                Enabled = true,
                Source = options.Source,
                Author = Environment.UserName,
                Tags = new List<string> { "extracted", "hash" }
            });
        }

        // 2) PE 特征
        if (options.IncludePeTraits)
        {
            var pe = PeInspector.Inspect(bytes);
            result.IsPe = pe.IsPe;
            if (pe.IsPe)
            {
                result.PeInfo = pe.Describe();
                result.Notes.Add(pe.Describe());
            }
            else
            {
                result.Notes.Add("不是 PE 文件，跳过 PE 节区特征。");
            }
        }

        // 3) 可打印字符串（挑最“特异”的若干条，过滤掉编译器通用噪音）
        if (options.IncludeStrings)
        {
            var strings = ExtractStrings(bytes, options.MinStringLength)
                .Where(s => !IsGenericNoise(s))
                .Distinct(StringComparer.Ordinal)
                .OrderByDescending(s => Score(s))
                .Take(options.MaxStrings)
                .ToList();

            foreach (var s in strings)
            {
                var shortHash = ShortHash(s);
                result.Rules.Add(new SignatureRule
                {
                    Id = "EXTRACT-STR-" + shortHash,
                    Name = "提取特征：" + baseName + "（字符串）",
                    Description = $"由 {Path.GetFileName(filePath)} 提取的文本特征片段",
                    Severity = options.Severity,
                    Kind = SignatureKind.TextPattern,
                    Pattern = s,
                    Enabled = true,
                    Source = options.Source,
                    Author = Environment.UserName,
                    Tags = new List<string> { "extracted", "string" }
                });
            }

            if (strings.Count == 0)
            {
                result.Notes.Add("未提取到有区分度的字符串（可能样本过小或均为通用字符串）。");
            }
        }

        return result;
    }

    /// <summary>提取长度 >= minLength 的可打印 ASCII 字符串。</summary>
    public static IEnumerable<string> ExtractStrings(byte[] data, int minLength = 8)
    {
        var sb = new StringBuilder();
        foreach (var b in data)
        {
            if (b is >= 0x20 and <= 0x7E)
            {
                sb.Append((char)b);
            }
            else
            {
                if (sb.Length >= minLength)
                {
                    yield return sb.ToString();
                }
                sb.Clear();
            }
        }

        if (sb.Length >= minLength)
        {
            yield return sb.ToString();
        }
    }

    /// <summary>过滤编译器/运行时通用字符串，这些几乎没有区分度。</summary>
    private static bool IsGenericNoise(string s)
    {
        string[] noise =
        {
            "Microsoft", "Copyright", "System.", "System,", "mscorlib", "================================",
            ".NETFramework", "Assembly", "GetTypes", "get_", "set_", "<Module>", "LICENSE",
            "http://www.w3.org", "Version=", "Culture=", "PublicKeyToken",
            // .NET 编译器生成的类型名（运行时元数据，所有 .NET 程序都有一堆），
            // 对“识别某个具体程序”毫无帮助，必须过滤掉。
            "+=<>c__DisplayClass", "d__", "b__", "<>c", "<PrivateImplementationDetails>",
            "__StaticArrayInitTypeSize", "__methodptr", "<>1__state", "get_", "set_",
            "AvFramework.", "System.Runtime"
        };

        if (noise.Any(n => s.Contains(n, StringComparison.Ordinal)))
        {
            return true;
        }

        // 编译器生成的 lambda/局部函数/后备字段名：
        //   <ScanAsync>g__RecordEnumerationError|0
        //   <AutoQuarantineOnlyInAllowedRoots>k__BackingField
        // 这些是 C# 编译器的内部命名，跨版本/跨构建都会变，不具稳定性。
        if (s.Contains("k__BackingField", StringComparison.Ordinal) ||
            System.Text.RegularExpressions.Regex.IsMatch(s, @"^<\w+>g__") ||
            System.Text.RegularExpressions.Regex.IsMatch(s, @"^<\w+>d__\d+"))
        {
            return true;
        }

        // 纯标识符样式的类名/命名空间（如 Foo.Bar+Baz）不具区分度：
        // 不含空格、不含路径分隔符、且不像一句人类可读的文本。
        var looksLikeTypeName =
            s.Contains('.') && !s.Contains(' ') && !s.Contains(':') && !s.Contains('/') && !s.Contains('\\');
        if (looksLikeTypeName && s.Length < 60)
        {
            return true;
        }

        // 绝对路径（含构建机信息）容易失效，也不是稳定特征。
        if (s.Contains(@":\") && s.Length > 40)
        {
            return true;
        }

        // 含大量重复字符（如 "================"）没有区分度。
        if (s.Distinct().Count() <= 4)
        {
            return true;
        }

        return false;
    }

    /// <summary>给字符串打分：越长、越含符号/数字，越像个有区分度的特征。</summary>
    private static int Score(string s)
    {
        var special = s.Count(c => !char.IsLetterOrDigit(c) && c != ' ');
        return s.Length + special * 3;
    }

    private static string ShortHash(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..12];
}

/// <summary>PE 文件基本信息（只读头部，不执行任何内容）。</summary>
public sealed class PeInfo
{
    public bool IsPe { get; init; }
    public string Machine { get; init; } = "";
    public bool Is64Bit { get; init; }
    public int SectionCount { get; init; }
    public List<string> Sections { get; init; } = new();
    public DateTimeOffset? TimeStamp { get; init; }

    public string Describe() =>
        IsPe
            ? $"PE {(Is64Bit ? "64" : "32")} 位，{Machine}，节区 {SectionCount} 个：{string.Join(", ", Sections)}" +
              (TimeStamp.HasValue ? $"，编译时间 {TimeStamp:yyyy-MM-dd HH:mm}" : "")
            : "非 PE 文件";
}

/// <summary>最小化的 PE 头解析器（只读，不加载/不执行样本）。</summary>
public static class PeInspector
{
    public static PeInfo Inspect(byte[] data)
    {
        try
        {
            if (data.Length < 0x40 || data[0] != (byte)'M' || data[1] != (byte)'Z')
            {
                return new PeInfo { IsPe = false };
            }

            var peOffset = BitConverter.ToInt32(data, 0x3C);
            if (peOffset <= 0 || peOffset + 24 > data.Length)
            {
                return new PeInfo { IsPe = false };
            }

            if (data[peOffset] != (byte)'P' || data[peOffset + 1] != (byte)'E')
            {
                return new PeInfo { IsPe = false };
            }

            var machine = BitConverter.ToUInt16(data, peOffset + 4);
            var sectionCount = BitConverter.ToUInt16(data, peOffset + 6);
            var timeStamp = BitConverter.ToUInt32(data, peOffset + 8);

            // COFF 头大小固定 20 字节，Optional Header 紧跟其后（PE 签名 4 字节 + COFF 20 字节）。
            var optHeaderOffset = peOffset + 4 + 20;
            var magic = optHeaderOffset + 2 <= data.Length
                ? BitConverter.ToUInt16(data, optHeaderOffset)
                : (ushort)0;
            // 0x20B = PE32+（64 位），0x10B = PE32（32 位）
            var is64 = magic == 0x20B;

            // 位数以 Machine 为准更稳妥；Optional Header 用于交叉确认。
            var machineIs64 = machine is 0x8664 or 0xAA64 or 0x0200;
            if (machineIs64 != is64 && machineIs64)
            {
                is64 = true;
            }

            var sections = new List<string>();
            var sectionTableOffset = optHeaderOffset + BitConverter.ToUInt16(data, peOffset + 20);
            for (var i = 0; i < Math.Min((int)sectionCount, 32); i++)
            {
                var off = sectionTableOffset + i * 40;
                if (off + 8 > data.Length)
                {
                    break;
                }

                var name = Encoding.ASCII.GetString(data, off, 8).TrimEnd('\0').Trim();
                if (!string.IsNullOrEmpty(name))
                {
                    sections.Add(name);
                }
            }

            DateTimeOffset? ts = null;
            try
            {
                if (timeStamp > 0 && timeStamp < 0x7FFFFFFF)
                {
                    ts = DateTimeOffset.FromUnixTimeSeconds(timeStamp);
                }
            }
            catch
            {
                // 时间戳异常时忽略
            }

            return new PeInfo
            {
                IsPe = true,
                Machine = machine switch
                {
                    0x14C => "x86",
                    0x8664 => "x64",
                    0xAA64 => "ARM64",
                    0x1C0 => "ARM",
                    _ => $"0x{machine:X4}"
                },
                Is64Bit = is64,
                SectionCount = sectionCount,
                Sections = sections,
                TimeStamp = ts
            };
        }
        catch
        {
            return new PeInfo { IsPe = false };
        }
    }
}
