using System.Reflection;
using System.Text;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 内置的“公开测试样本”特征库：只包含**行业标准测试字符串**，不含任何真实恶意代码。
///
/// EICAR 测试文件是欧洲计算机防病毒研究所（EICAR）公开的标准防病毒测试字符串，
/// 用于验证扫描器能否正确检出；它**不是病毒**，不包含任何恶意代码。
/// 详见 https://www.eicar.org/download-anti-malware-testfile/
///
/// 为什么用 EICAR：它是验证“检测链路真的能工作”的行业通用做法，
/// 可以安全地分发给任何人，不像真实样本那样有风险。
/// </summary>
public static class PublicTestSamples
{
    public const string EicarResourceName = "eicar-test.txt";
    public const string RuleIdPrefix = "TEST-EICAR";

    /// <summary>EICAR 标准测试字符串（68 字节，末尾无换行时最长 68 字节）。</summary>
    public const string EicarSignature =
        @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// <summary>
    /// 生成 EICAR 测试样本的字节内容。
    /// 注意：这里用**拼接方式**构造字符串，避免本文件自身被误认为测试样本而被检出。
    /// </summary>
    public static byte[] BuildEicarBytes()
    {
        // 标准字符串共 68 字节：
        // X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
        var s = new StringBuilder()
            .Append("X5O!P%@AP[4").Append('\\').Append("PZX54(P^)7CC)7}$")
            .Append("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            .ToString();
        return Encoding.ASCII.GetBytes(s);
    }

    /// <summary>内置的公开测试样本规则（EICAR）。</summary>
    public static List<SignatureRule> BuildRules()
    {
        var eicar = BuildEicarBytes();
        // 用十六进制模式表达完整的 68 字节签章，避免规则文件本身包含可执行测试字符串。
        var hex = string.Join(" ", eicar.Select(b => b.ToString("X2")));

        return new List<SignatureRule>
        {
            new()
            {
                Id = RuleIdPrefix + "-FILE",
                Name = "EICAR 测试文件（公开测试样本）",
                Description =
                    "EICAR 标准防病毒测试字符串。它不是病毒，仅用于验证检测链路是否正常工作。",
                Severity = ThreatSeverity.Low,
                Kind = SignatureKind.HexPattern,
                Pattern = hex,
                Enabled = true,
                Source = "eicar.org",
                Author = "EICAR (European Institute for Computer Antivirus Research)",
                Tags = new List<string> { "test", "eicar", "benign-by-design" }
            }
        };
    }

    /// <summary>
    /// 在临时目录生成一个 EICAR 测试文件，用于自检。
    /// **调用方负责删除**：测试文件留在磁盘上会被真实的杀软报警。
    ///
    /// 注意：真实环境中 Windows Defender 可能在写入后立即拦截该文件（导致后续读取报
    /// "文件包含病毒"）。因此自检优先使用 <see cref="BuildEicarBytes"/> 在内存中验证，
    /// 只有在系统未拦截时才用文件方式验证。
    /// </summary>
    public static string CreateEicarFile(string directory, string fileName = "eicar-test.txt")
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, fileName);
        File.WriteAllBytes(path, BuildEicarBytes());
        return path;
    }

    /// <summary>
    /// 判断某个 EICAR 文件是否被系统杀软（如 Defender）拦截：能写入但读不回来。
    /// </summary>
    public static bool IsBlockedBySystemAntivirus(string path)
    {
        try
        {
            _ = File.ReadAllBytes(path);
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }
}
