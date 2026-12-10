using System.Security.Cryptography;
using System.Text;
using AvFramework.Core.Models;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// 流式匹配器的正确性测试。重点是**跨分块边界**的模式：
/// 如果重叠区计算有误，模式恰好被切在块与块之间时就会漏检，这类 bug 在常规测试里很难暴露。
/// </summary>
public class StreamingSignatureMatcherTests : IDisposable
{
    private const string Marker = "AVFRAMEWORK-DEMO-THREAT-BETA";
    private const long BigLimit = 1024L * 1024 * 1024;

    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    private static List<SignatureRule> TextRule(string pattern = Marker) => new()
    {
        new SignatureRule
        {
            Id = "T", Name = "文本规则", Kind = SignatureKind.TextPattern,
            Pattern = pattern, Severity = ThreatSeverity.High
        }
    };

    private string WriteBytes(string name, byte[] data)
    {
        var path = _ws.GetPath(name);
        File.WriteAllBytes(path, data);
        return path;
    }

    [Fact]
    public void Match_NormalFile_DetectsMarker()
    {
        var path = _ws.WriteFile("a.bin", "header:" + Marker + ":footer");

        var detection = StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit);

        Assert.NotNull(detection);
        Assert.Equal("T", detection!.RuleId);
    }

    [Fact]
    public void Match_ReportsAbsoluteOffset()
    {
        var prefix = new string('x', 100);
        var path = _ws.WriteFile("a.bin", prefix + Marker);

        var detection = StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit);

        Assert.NotNull(detection);
        Assert.Contains("偏移 100", detection!.MatchDetail);
    }

    [Theory]
    [InlineData(0)]      // 恰好从块边界开始
    [InlineData(-1)]     // 跨越块边界
    [InlineData(1)]      // 紧贴边界后
    public void Match_MarkerStraddlingChunkBoundary_IsStillFound(int markerOffsetFromBoundary)
    {
        const int chunkSize = 1024;
        var markerBytes = Encoding.UTF8.GetBytes(Marker);

        // 构造数据，使标记的第一个字节位于 chunkSize 边界的 markerOffsetFromBoundary 处。
        var start = chunkSize + markerOffsetFromBoundary;
        var data = new byte[start + markerBytes.Length];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)'x';
        }
        Array.Copy(markerBytes, 0, data, start, markerBytes.Length);

        var path = WriteBytes($"boundary{markerOffsetFromBoundary}.bin", data);

        var detection = StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit, chunkSize);

        Assert.NotNull(detection);
        Assert.Contains($"偏移 {start}", detection!.MatchDetail);
    }

    [Fact]
    public void Match_LongPatternAcrossManyChunks_IsFound()
    {
        const int chunkSize = 256;
        // 模式比一块还长，必须靠重叠区才能跨块命中。
        var pattern = new string('Q', chunkSize * 2 + 17);
        var data = Encoding.UTF8.GetBytes(new string('a', 300) + pattern + new string('b', 300));
        var path = WriteBytes("long.bin", data);

        var detection = StreamingSignatureMatcher.MatchFile(path, TextRule(pattern), BigLimit, chunkSize);

        Assert.NotNull(detection);
    }

    [Fact]
    public void Match_MarkerAtVeryEndOfFile_IsFound()
    {
        const int chunkSize = 512;
        var data = new byte[chunkSize * 4];
        Array.Fill(data, (byte)'z');
        var marker = Encoding.UTF8.GetBytes(Marker);
        Array.Copy(marker, 0, data, data.Length - marker.Length, marker.Length);
        var path = WriteBytes("tail.bin", data);

        var detection = StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit, chunkSize);

        Assert.NotNull(detection);
        Assert.Contains($"偏移 {data.Length - marker.Length}", detection!.MatchDetail);
    }

    [Fact]
    public void Match_FilesLargerThanChunkCount_NoDuplicateOrMissedDetection()
    {
        // 5 块的文件，标记在最后一块。
        const int chunkSize = 128;
        var data = new byte[chunkSize * 5];
        Array.Fill(data, (byte)'a');
        var marker = Encoding.UTF8.GetBytes(Marker);
        Array.Copy(marker, 0, data, chunkSize * 4 + 30, marker.Length);
        var path = WriteBytes("multi.bin", data);

        var detection = StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit, chunkSize);

        Assert.NotNull(detection);
        Assert.Contains($"偏移 {chunkSize * 4 + 30}", detection!.MatchDetail);
    }

    [Fact]
    public void Match_Sha256Rule_MatchesRealHash()
    {
        var content = "payload to hash";
        var path = _ws.WriteFile("h.bin", content);
        var expected = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();
        var rules = new List<SignatureRule>
        {
            new() { Id = "H", Name = "哈希", Kind = SignatureKind.Sha256, Pattern = expected }
        };

        var detection = StreamingSignatureMatcher.MatchFile(path, rules, BigLimit);

        Assert.NotNull(detection);
        Assert.Equal(expected, detection!.Sha256);
    }

    [Fact]
    public void Match_Sha256_IsCorrectForMultiChunkFile()
    {
        // 增量哈希若把重叠区重复计入，2000 字节 / 256 字节块就会算错。
        const int chunkSize = 256;
        var data = new byte[2000];
        Random.Shared.NextBytes(data);
        var path = WriteBytes("hashmulti.bin", data);
        var expected = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var rules = new List<SignatureRule>
        {
            new() { Id = "H", Name = "哈希", Kind = SignatureKind.Sha256, Pattern = expected }
        };

        var detection = StreamingSignatureMatcher.MatchFile(path, rules, BigLimit, chunkSize);

        Assert.NotNull(detection);
        Assert.Equal(expected, detection!.Sha256);
    }

    [Fact]
    public void Match_HexRule_CrossChunkBoundary()
    {
        const int chunkSize = 512;
        // "AVFRAMEWORK-DEMO-THREAT" 的字节序列
        var hexBytes = new byte[]
        {
            0x41, 0x56, 0x46, 0x52, 0x41, 0x4D, 0x45, 0x57, 0x4F, 0x52, 0x4B, 0x2D,
            0x44, 0x45, 0x4D, 0x4F, 0x2D, 0x54, 0x48, 0x52, 0x45, 0x41, 0x54
        };
        var data = new byte[chunkSize * 2];
        Array.Fill(data, (byte)'x');
        Array.Copy(hexBytes, 0, data, chunkSize - 5, hexBytes.Length);
        var path = WriteBytes("hex.bin", data);
        var rules = new List<SignatureRule>
        {
            new()
            {
                Id = "X", Name = "十六进制", Kind = SignatureKind.HexPattern,
                Pattern = string.Join(" ", hexBytes.Select(b => b.ToString("X2")))
            }
        };

        var detection = StreamingSignatureMatcher.MatchFile(path, rules, BigLimit, chunkSize);

        Assert.NotNull(detection);
        Assert.Contains($"偏移 {chunkSize - 5}", detection!.MatchDetail);
    }

    [Fact]
    public void Match_EmptyFile_ReturnsNull()
    {
        var path = WriteBytes("empty.bin", Array.Empty<byte>());

        Assert.Null(StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit));
    }

    [Fact]
    public void Match_BenignContent_ReturnsNull()
    {
        var path = _ws.WriteFile("benign.txt", new string('a', 100_000));

        Assert.Null(StreamingSignatureMatcher.MatchFile(path, TextRule(), BigLimit));
    }

    [Fact]
    public void Match_FileOverLimit_ReturnsNullWithoutReading()
    {
        var path = _ws.WriteFile("big.txt", new string('a', 10_000));

        Assert.Null(StreamingSignatureMatcher.MatchFile(path, TextRule(), maxFileSizeBytes: 100));
    }

    [Fact]
    public void Match_MissingFile_ReturnsNull()
    {
        Assert.Null(StreamingSignatureMatcher.MatchFile(_ws.GetPath("nope.bin"), TextRule(), BigLimit));
    }

    [Fact]
    public void Match_DisabledRule_IsIgnored()
    {
        var path = _ws.WriteFile("d.txt", Marker);
        var rules = TextRule();
        rules[0].Enabled = false;

        Assert.Null(StreamingSignatureMatcher.MatchFile(path, rules, BigLimit));
    }

    [Fact]
    public void Match_RegexRule_StillWorks()
    {
        var path = _ws.WriteFile("r.txt", "xx avframework-demo-regex yy");
        var rules = new List<SignatureRule>
        {
            new() { Id = "R", Name = "正则", Kind = SignatureKind.Regex, Pattern = "(?i)AVFRAMEWORK-DEMO-REGEX" }
        };

        var detection = StreamingSignatureMatcher.MatchFile(path, rules, BigLimit);

        Assert.NotNull(detection);
        Assert.Equal("R", detection!.RuleId);
    }

    [Fact]
    public void Match_FirstRuleInOrderWins_ConsistentWithInMemoryMatcher()
    {
        // 两条规则都能命中同一个文件，应返回特征库中靠前的那条，与 SignatureMatcher 行为一致。
        var path = _ws.WriteFile("order.bin", "AAAA" + Marker);
        var rules = new List<SignatureRule>
        {
            new() { Id = "SECOND", Name = "后面", Kind = SignatureKind.TextPattern, Pattern = Marker },
            new() { Id = "FIRST", Name = "前面", Kind = SignatureKind.TextPattern, Pattern = "AAAA" }
        };

        var detection = StreamingSignatureMatcher.MatchFile(path, rules, BigLimit);

        Assert.NotNull(detection);
        Assert.Equal("SECOND", detection!.RuleId);
    }
}
