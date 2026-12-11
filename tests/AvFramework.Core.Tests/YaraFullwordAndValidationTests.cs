using System.Text;
using AvFramework.Core.Models;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// fullword 修饰符与"不支持构造必须拒绝"的回归测试。
///
/// 背景：这两类缺陷都会造成**静默失效**（规则看起来已入库，实际永远不命中），
/// 或反之造成**误报**，因此必须有断言锁住。
/// </summary>
public class YaraFullwordAndValidationTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    /// <summary>构造单字符串规则并返回编译后的规则；被校验器拒绝时返回 null。</summary>
    private SignatureRule? BuildRule(string yara)
    {
        var parse = YaraParser.Parse(yara);
        if (parse.Rules.Count == 0)
        {
            return null;
        }

        var rule = YaraParser.ToSignatureRule(parse.Rules[0]);
        return SignatureValidator.IsValid(rule) ? rule : null;
    }

    private bool? Match(string yara, string content)
    {
        var rule = BuildRule(yara);
        if (rule is null)
        {
            return null;
        }

        var path = _ws.WriteFile("t-" + Guid.NewGuid().ToString("N")[..8] + ".txt", content);
        var detection = StreamingSignatureMatcher.MatchFile(
            path, new List<SignatureRule> { rule }, long.MaxValue);
        return detection is not null;
    }

    // ---------------- 字面量 fullword ----------------

    [Theory]
    [InlineData("eval(")]              // 文件末尾
    [InlineData("eval( ")]             // 后随空格
    [InlineData("xx eval( yy")]        // 两侧空格
    public void LiteralFullword_MatchesWhenBoundedByNonAlphanumeric(string content)
    {
        // 签名末尾是标点 "("，旧实现用 \b 近似会全部漏检
        Assert.True(Match("""rule A { strings: $a = "eval(" fullword condition: $a }""", content));
    }

    [Theory]
    [InlineData("eval(x")]      // 后接字母
    [InlineData("xxeval(yy")]   // 前后都是字母
    [InlineData("aeval(b")]
    public void LiteralFullword_DoesNotMatchInsideWord(string content)
    {
        Assert.False(Match("""rule A { strings: $a = "eval(" fullword condition: $a }""", content));
    }

    [Theory]
    [InlineData("<?php", true)]
    [InlineData("x<?php", false)]
    [InlineData("<?php ?>", true)]
    public void LiteralFullword_HandlesLeadingPunctuation(string content, bool expected)
    {
        // webshell 规则的典型形态：首字符是 "<"
        Assert.Equal(expected,
            Match("""rule P { strings: $a = "<?php" fullword condition: $a }""", content));
    }

    // ---------------- 正则 fullword ----------------

    [Fact]
    public void RegexFullword_RejectsMatchInsideLongerHexRun()
    {
        // 关键回归：此前正则字符串的 fullword 修饰符被完全忽略，
        // 导致在 gdi32.dll 的长十六进制串中间截取 20 位而误报。
        const string yara = """rule R { strings: $a = /[0-9a-fA-F]{20}/ fullword ascii condition: $a }""";
        var hex20 = "A03EF8AF536AA88A6CF9";

        Assert.False(Match(yara, hex20 + hex20));   // 40 位连续，中间截取不算 fullword
        Assert.False(Match(yara, hex20 + "Z"));     // 后接字母
        Assert.True(Match(yara, hex20));            // 文件边界
        Assert.True(Match(yara, "@" + hex20 + "@")); // 两侧非字母数字
    }

    // ---------------- 不支持构造必须被拒绝 ----------------

    [Theory]
    [InlineData("""rule X { strings: $a = { 4D 5A [2-4] 50 45 } condition: $a }""", "十六进制跳转")]
    [InlineData("""rule X { strings: $a = { 4D 5A ( 41 | 42 ) 50 } condition: $a }""", "交替")]
    [InlineData("""rule X { strings: $a = { 4D 5A 9? 50 } condition: $a }""", "半字节通配")]
    [InlineData("""rule X { strings: $a = "MZ" condition: $a and pe.is_dll }""", "模块引用")]
    [InlineData("""rule X { strings: $a = "MZ" condition: $a and uint16(0)==0x5A4D }""", "内建函数")]
    [InlineData("""rule X { strings: $a = "MZ" condition: $a and #a > 1 }""", "字符串偏移")]
    [InlineData("""rule X { strings: $a = "MZ" condition: $a and entrypoint }""", "entrypoint")]
    [InlineData("""rule X { strings: $a = "abc" xor condition: $a }""", "xor")]
    public void UnsupportedConstructs_AreRejectedNotSilentlyImported(string yara, string expectedReason)
    {
        var parse = YaraParser.Parse(yara);
        Assert.Single(parse.Rules);

        var rule = YaraParser.ToSignatureRule(parse.Rules[0]);
        var issues = SignatureValidator.Validate(rule);

        // 必须是"错误"级，从而在导入时被拒绝——否则会入库但永不命中
        Assert.Contains(issues, i => i.IsError && i.Message.Contains(expectedReason));
        Assert.False(SignatureValidator.IsValid(rule));
    }

    [Fact]
    public void SupportedRule_IsStillAccepted()
    {
        // 反向保护：不能因为新增校验把正常规则也拒了
        var rule = BuildRule("""rule Ok { strings: $a = "MARKER" condition: $a }""");

        Assert.NotNull(rule);
    }

    [Fact]
    public void UnsupportedReason_IsReportedPerFeature()
    {
        var parse = YaraParser.Parse(
            """rule X { strings: $a = { 4D 5A [2-4] 50 } $b = "abc" xor condition: $a and $b }""");

        var features = YaraParser.FindUnsupportedFeatures(parse.Rules[0]);

        Assert.Contains(features, f => f.Contains("十六进制跳转"));
        Assert.Contains(features, f => f.Contains("xor"));
    }
}
