using System.Security.Cryptography;
using System.Text;
using AvFramework.Core.Models;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

public class SignatureMatcherTests
{
    private static (byte[] Data, string Sha256) Prepare(string text)
    {
        var data = Encoding.UTF8.GetBytes(text);
        return (data, Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant());
    }

    [Fact]
    public void TextPattern_MatchesMarker()
    {
        var (data, sha) = Prepare("header:" + SampleRules.ThreatMarker + ":footer");

        var detection = SignatureMatcher.Match("f.bin", data, sha, SampleRules.Create(), data.Length);

        Assert.NotNull(detection);
        Assert.Equal("T-TEXT", detection!.RuleId);
        Assert.Contains("偏移", detection.MatchDetail);
    }

    [Fact]
    public void HexPattern_MatchesByteSequence()
    {
        var (data, sha) = Prepare("x" + SampleRules.HexMarker + "x");

        var detection = SignatureMatcher.Match("f.bin", data, sha, SampleRules.Create(), data.Length);

        Assert.NotNull(detection);
        Assert.Equal("T-HEX", detection!.RuleId);
    }

    [Fact]
    public void Regex_MatchesCaseInsensitively()
    {
        var (data, sha) = Prepare("avframework-demo-regex-marker");

        var detection = SignatureMatcher.Match("f.txt", data, sha, SampleRules.Create(), data.Length);

        Assert.NotNull(detection);
        Assert.Equal("T-REGEX", detection!.RuleId);
    }

    [Fact]
    public void Sha256_MatchesExactHashOnly()
    {
        var (data, sha) = Prepare("harmless content");
        var rules = new List<SignatureRule>
        {
            new() { Id = "H", Name = "哈希", Kind = SignatureKind.Sha256, Pattern = sha }
        };

        Assert.NotNull(SignatureMatcher.Match("a", data, sha, rules, data.Length));

        var other = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("different")));
        Assert.Null(SignatureMatcher.Match("a", data, other, rules, data.Length));
    }

    [Fact]
    public void BenignContent_IsNotDetected()
    {
        var (data, sha) = Prepare("Hello AV Framework. This is a benign sample.");

        Assert.Null(SignatureMatcher.Match("hello.txt", data, sha, SampleRules.Create(), data.Length));
    }

    [Fact]
    public void DisabledRule_IsSkipped()
    {
        var (data, sha) = Prepare("THIS-RULE-IS-DISABLED");
        var rules = new List<SignatureRule>
        {
            new()
            {
                Id = "D", Name = "停用", Kind = SignatureKind.TextPattern,
                Pattern = "THIS-RULE-IS-DISABLED", Enabled = false
            }
        };

        Assert.Null(SignatureMatcher.Match("a", data, sha, rules, data.Length));
    }

    [Fact]
    public void InvalidRegex_DoesNotThrow()
    {
        var (data, sha) = Prepare("anything");
        var rules = new List<SignatureRule>
        {
            new() { Id = "BAD", Name = "非法正则", Kind = SignatureKind.Regex, Pattern = "([unclosed" }
        };

        var detection = SignatureMatcher.Match("a", data, sha, rules, data.Length);

        Assert.Null(detection);
    }

    [Fact]
    public void Detection_ExposesSeverityAndSize()
    {
        var (data, sha) = Prepare(SampleRules.ThreatMarker);

        var detection = SignatureMatcher.Match("f.bin", data, sha, SampleRules.Create(), 1536);

        Assert.NotNull(detection);
        Assert.Equal(ThreatSeverity.High, detection!.Severity);
        Assert.Equal("High", detection.SeverityText);
        Assert.Equal("1.5 KB", detection.SizeText);
    }
}
