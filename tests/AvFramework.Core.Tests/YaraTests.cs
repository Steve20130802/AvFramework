using AvFramework.Core.Models;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

public class YaraParserTests
{
    [Fact]
    public void Parse_SimpleRule_ExtractsNameTagsAndCondition()
    {
        var parse = YaraParser.Parse("""
            rule Demo_Rule : tag1 tag2
            {
                meta:
                    description = "desc"
                    author = "me"
                strings:
                    $a = "MARKER"
                condition:
                    $a
            }
            """);

        var rule = Assert.Single(parse.Rules);
        Assert.Equal("Demo_Rule", rule.Name);
        Assert.Equal(new[] { "tag1", "tag2" }, rule.Tags);
        Assert.Equal("MARKER", Assert.Single(rule.Strings).Text);
        Assert.Equal("$a", rule.Condition);
        Assert.Equal("desc", rule.Meta["description"]);
    }

    [Fact]
    public void Parse_MultipleRules_ReturnsAll()
    {
        var parse = YaraParser.Parse("""
            rule A { strings: $a = "AAA" condition: $a }
            rule B { strings: $b = "BBB" condition: $b }
            """);

        Assert.Equal(2, parse.Rules.Count);
        Assert.Equal("A", parse.Rules[0].Name);
        Assert.Equal("B", parse.Rules[1].Name);
    }

    [Fact]
    public void Parse_CommentsAreIgnored()
    {
        var parse = YaraParser.Parse("""
            // 这是注释 rule Fake { }
            rule Real
            {
                /* 块注释 rule AlsoFake { } */
                strings:
                    $a = "X"
                condition:
                    $a
            }
            """);

        var rule = Assert.Single(parse.Rules);
        Assert.Equal("Real", rule.Name);
    }

    [Fact]
    public void Parse_HexString_WithWildcard()
    {
        var parse = YaraParser.Parse("""rule H { strings: $h = { 41 ?? 4D 45 } condition: $h }""");
        var s = Assert.Single(parse.Rules[0].Strings);

        Assert.Equal(YaraStringKind.Hex, s.Kind);
        Assert.Equal(4, s.Bytes.Length);
        Assert.Equal(new[] { false, true, false, false }, s.Wildcards);
    }

    [Fact]
    public void Parse_RegexString_WithNocase()
    {
        var parse = YaraParser.Parse("""rule R { strings: $r = /ab+c/ nocase condition: $r }""");
        var s = Assert.Single(parse.Rules[0].Strings);

        Assert.Equal(YaraStringKind.Regex, s.Kind);
        Assert.Equal("ab+c", s.Text);
        Assert.True(s.NoCase);
    }

    [Fact]
    public void Parse_TextString_EscapesAreDecoded()
    {
        var parse = YaraParser.Parse("""rule E { strings: $a = "line1\nline2\t\"quoted\"" condition: $a }""");
        var s = Assert.Single(parse.Rules[0].Strings);

        Assert.Contains("\n", s.Text);
        Assert.Contains("\t", s.Text);
        Assert.Contains("\"quoted\"", s.Text);
    }

    [Fact]
    public void Parse_RuleWithoutCondition_IsRejectedWithWarning()
    {
        var parse = YaraParser.Parse("""rule NoCond { strings: $a = "X" }""");

        Assert.Empty(parse.Rules);
        Assert.Contains(parse.Warnings, w => w.Contains("condition"));
    }

    [Fact]
    public void Parse_EmptyInput_ReturnsNoRules()
    {
        var parse = YaraParser.Parse("");

        Assert.Empty(parse.Rules);
    }

    [Fact]
    public void Parse_Garbage_ReturnsWarningNotThrow()
    {
        var parse = YaraParser.Parse("this is not a yara rule at all");

        Assert.Empty(parse.Rules);
        Assert.NotEmpty(parse.Warnings);
    }

    [Fact]
    public void Parse_MissingClosingBrace_ReportsWarning()
    {
        var parse = YaraParser.Parse("""rule Broken { strings: $a = "X" condition: $a """);

        Assert.Empty(parse.Rules);
        Assert.NotEmpty(parse.Warnings);
    }

    [Fact]
    public void ToSignatureRule_MapsMetadata()
    {
        var parse = YaraParser.Parse("""
            rule Mapped : t1
            {
                meta:
                    description = "the description"
                    author = "the author"
                    reference = "https://example.org/rule"
                strings:
                    $a = "X"
                condition:
                    $a
            }
            """);

        var rule = YaraParser.ToSignatureRule(parse.Rules[0]);

        Assert.Equal("YARA-Mapped", rule.Id);
        Assert.Equal(SignatureKind.Yara, rule.Kind);
        Assert.Equal("the description", rule.Description);
        Assert.Equal("the author", rule.Author);
        Assert.Equal("https://example.org/rule", rule.Source);
        Assert.Contains("t1", rule.Tags);
        Assert.NotNull(rule.YaraSource);
    }
}

public class YaraConditionEvaluatorTests
{
    private static bool Eval(string condition, Dictionary<string, bool> hits, long size = 1000) =>
        YaraConditionEvaluator.Evaluate(condition, hits, new YaraScanContext(size));

    [Fact]
    public void SingleString()
    {
        Assert.True(Eval("$a", new() { ["$a"] = true }));
        Assert.False(Eval("$a", new() { ["$a"] = false }));
    }

    [Fact]
    public void Not()
    {
        Assert.False(Eval("not $a", new() { ["$a"] = true }));
        Assert.True(Eval("not $a", new() { ["$a"] = false }));
    }

    [Fact]
    public void AndOr_Precedence()
    {
        var hits = new Dictionary<string, bool> { ["$a"] = true, ["$b"] = false, ["$c"] = true };

        // and 优先于 or：$a and $b or $c == ($a and $b) or $c == true
        Assert.True(Eval("$a and $b or $c", hits));
        Assert.False(Eval("$b and $a or $b", hits));
    }

    [Fact]
    public void Parentheses_OverridePrecedence()
    {
        var hits = new Dictionary<string, bool> { ["$a"] = true, ["$b"] = false, ["$c"] = true };

        // $a and ($b or $c) == true and (false or true) == true
        Assert.True(Eval("$a and ($b or $c)", hits));
    }

    [Fact]
    public void AllOfThem_And_AnyOfThem()
    {
        Assert.True(Eval("all of them", new() { ["$a"] = true, ["$b"] = true }));
        Assert.False(Eval("all of them", new() { ["$a"] = true, ["$b"] = false }));
        Assert.True(Eval("any of them", new() { ["$a"] = false, ["$b"] = true }));
        Assert.False(Eval("any of them", new() { ["$a"] = false, ["$b"] = false }));
    }

    [Fact]
    public void NOfThem()
    {
        var hits = new Dictionary<string, bool> { ["$a"] = true, ["$b"] = true, ["$c"] = false };

        Assert.True(Eval("2 of them", hits));
        Assert.False(Eval("3 of them", hits));
    }

    [Fact]
    public void WildcardPrefixGroup()
    {
        var hits = new Dictionary<string, bool>
        {
            ["$s1"] = true, ["$s2"] = true, ["$other"] = false
        };

        Assert.True(Eval("all of ($s*)", hits));
        Assert.True(Eval("any of ($s*)", hits));
        Assert.False(Eval("all of ($*)", hits));
    }

    [Fact]
    public void FileSizeComparisons()
    {
        Assert.True(Eval("filesize < 2000", new Dictionary<string, bool>(), 1500));
        Assert.False(Eval("filesize < 1000", new Dictionary<string, bool>(), 1500));
        Assert.True(Eval("filesize > 1000", new Dictionary<string, bool>(), 1500));
        Assert.True(Eval("filesize == 1500", new Dictionary<string, bool>(), 1500));
    }

    [Fact]
    public void FileSizeWithUnits()
    {
        Assert.True(Eval("filesize < 1KB", new Dictionary<string, bool>(), 500));
        Assert.False(Eval("filesize < 1KB", new Dictionary<string, bool>(), 5000));
        Assert.True(Eval("filesize > 1MB", new Dictionary<string, bool>(), 2 * 1024 * 1024));
    }

    [Fact]
    public void UnsupportedSyntax_ReturnsFalse_WithoutThrowing()
    {
        // 模块引用等不支持的语法必须保守返回 false，绝不误报。
        Assert.False(Eval("pe.entry_point > 0", new() { ["$a"] = true }));
        Assert.False(Eval("this is nonsense ][", new() { ["$a"] = true }));
        Assert.False(Eval("", new() { ["$a"] = true }));
    }

    [Fact]
    public void EmptyHitSet_AllOfThemIsFalse()
    {
        Assert.False(Eval("all of them", new Dictionary<string, bool>()));
    }
}
