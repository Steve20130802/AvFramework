using System.Text;
using AvFramework.Core.Models;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

public class EicarAndPublicSamplesTests
{
    [Fact]
    public void EicarBytes_MatchOfficialStandardExactly()
    {
        var bytes = PublicTestSamples.BuildEicarBytes();
        var text = Encoding.ASCII.GetString(bytes);

        // 官方标准字符串：68 字节
        Assert.Equal(68, bytes.Length);
        Assert.Equal(
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            text);
    }

    [Fact]
    public void EicarRule_MatchesTheEicarBytes()
    {
        var rules = PublicTestSamples.BuildRules();
        var sample = PublicTestSamples.BuildEicarBytes();
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sample)).ToLowerInvariant();

        // 用整块匹配器验证规则本身正确（不落盘，避免被系统杀软拦截）
        var detection = SignatureMatcher.Match("<memory>", sample, sha, rules, sample.Length);

        Assert.NotNull(detection);
        Assert.StartsWith(PublicTestSamples.RuleIdPrefix, detection!.RuleId);
    }

    [Fact]
    public void EicarRule_DoesNotMatchArbitraryContent()
    {
        var rules = PublicTestSamples.BuildRules();
        var sample = Encoding.ASCII.GetBytes("just a normal text file, nothing special here");
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sample)).ToLowerInvariant();

        Assert.Null(SignatureMatcher.Match("<memory>", sample, sha, rules, sample.Length));
    }

    [Fact]
    public void EicarRule_IsHexEncoded_SoSourceFileDoesNotContainRawTestString()
    {
        // 规则本身用十六进制表达，避免仓库里出现“看起来像病毒”的明文
        var rule = PublicTestSamples.BuildRules()[0];

        Assert.Equal(SignatureKind.HexPattern, rule.Kind);
        Assert.DoesNotContain("EICAR-STANDARD", rule.Pattern);
        Assert.Equal("eicar.org", rule.Source);
        Assert.Contains("eicar", rule.Tags);
    }
}

public class SignatureDatabaseTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    private SignatureDatabase CreateAndLoad()
    {
        var db = new SignatureDatabase(_ws.GetPath("signatures.json"));
        db.Load();
        return db;
    }

    [Fact]
    public void FirstLoad_WritesBuiltInDatabaseIncludingEicar()
    {
        var db = CreateAndLoad();

        Assert.True(File.Exists(db.FilePath));
        Assert.Contains(db.Rules, r => r.Id.StartsWith(PublicTestSamples.RuleIdPrefix));
        Assert.Contains(db.Rules, r => r.Id == "DEMO-HASH-SAMPLE");
        Assert.True(db.Info.Version >= 1);
    }

    [Fact]
    public void Load_LegacyPlainArray_IsMigrated()
    {
        var path = _ws.GetPath("signatures.json");
        File.WriteAllText(path, """
            [ { "id": "OLD-1", "name": "旧规则", "kind": "TextPattern", "pattern": "LEGACY", "enabled": true } ]
            """);

        var db = new SignatureDatabase(path);
        db.Load();

        Assert.Single(db.Rules);
        Assert.Equal("OLD-1", db.Rules[0].Id);
    }

    [Fact]
    public void Import_YaraText_AddsYaraRule()
    {
        var db = CreateAndLoad();
        var before = db.Rules.Count;

        var result = db.Import("""
            rule Imported { strings: $a = "MARKER-XYZ" condition: $a }
            """, "test.yar");

        Assert.Equal(1, result.Added);
        Assert.Equal(before + 1, db.Rules.Count);
        Assert.Contains(db.Rules, r => r.Kind == SignatureKind.Yara && r.Id == "YARA-Imported");
    }

    [Fact]
    public void Import_DuplicateContent_IsSkipped()
    {
        var db = CreateAndLoad();
        var json = """
            [ { "id": "DUP-1", "name": "重复规则", "kind": "TextPattern", "pattern": "DUPLICATE-CONTENT", "enabled": true } ]
            """;

        var first = db.Import(json);
        var second = db.Import(json.Replace("DUP-1", "DUP-2"));

        Assert.Equal(1, first.Added);
        Assert.Equal(1, second.SkippedDuplicates);
        Assert.Equal(0, second.Added);
    }

    [Fact]
    public void Import_InvalidRule_IsRejected()
    {
        var db = CreateAndLoad();
        var badSha = """
            [ { "id": "BAD-SHA", "name": "坏哈希", "kind": "Sha256", "pattern": "not-a-hash", "enabled": true } ]
            """;

        var result = db.Import(badSha);

        Assert.Equal(1, result.Rejected);
        Assert.False(result.Success);
        Assert.DoesNotContain(db.Rules, r => r.Id == "BAD-SHA");
    }

    [Fact]
    public void Import_InvalidJson_ReportsIssueAndDoesNotThrow()
    {
        var db = CreateAndLoad();

        var result = db.Import("[ { this is broken json ]");

        Assert.True(result.Rejected > 0);
        Assert.NotEmpty(result.Issues);
    }

    [Fact]
    public void Import_UpdatesExistingById()
    {
        var db = CreateAndLoad();
        db.Import("""[ { "id": "UPD-1", "name": "v1", "kind": "TextPattern", "pattern": "PATTERN-V1", "enabled": true } ]""");

        var result = db.Import(
            """[ { "id": "UPD-1", "name": "v2", "kind": "TextPattern", "pattern": "PATTERN-V2", "enabled": true } ]""");

        Assert.Equal(1, result.Updated);
        Assert.Equal("v2", db.Rules.First(r => r.Id == "UPD-1").Name);
    }

    [Fact]
    public void ExportJson_CanBeReimported()
    {
        var db = CreateAndLoad();
        var json = db.ExportJson();

        var db2 = new SignatureDatabase(_ws.GetPath("other.json"));
        // 直接导入导出内容不应产生新规则（内容完全重复）
        var result = db2.Import(json);

        Assert.Equal(0, result.Rejected);
        Assert.True(result.SkippedDuplicates + result.Added > 0);
    }

    [Fact]
    public void ExportYara_OnlyContainsYaraRules()
    {
        var db = CreateAndLoad();
        db.Import("""rule OnlyYara { strings: $a = "SOMETHING-UNIQUE" condition: $a }""");

        var yar = db.ExportYara();

        Assert.Contains("rule OnlyYara", yar);
        Assert.DoesNotContain("DEMO-HASH-SAMPLE", yar);
    }

    [Fact]
    public void Statistics_ReflectsContent()
    {
        var db = CreateAndLoad();
        var stats = db.GetStatistics();

        Assert.Equal(db.Rules.Count, stats.Total);
        Assert.Equal(db.Rules.Count(r => r.Enabled), stats.Enabled);
        Assert.Equal(stats.Total, stats.ByKind.Values.Sum());
        Assert.Contains(SignatureKind.HexPattern, stats.ByKind.Keys);
    }

    [Fact]
    public void SetEnabled_And_Remove_Work()
    {
        var db = CreateAndLoad();
        var id = db.Rules[0].Id;

        Assert.True(db.SetEnabled(id, false));
        Assert.False(db.Rules.First(r => r.Id == id).Enabled);

        Assert.True(db.Remove(id));
        Assert.DoesNotContain(db.Rules, r => r.Id == id);
    }

    [Fact]
    public void Version_IncrementsOnSave()
    {
        var db = CreateAndLoad();
        var v1 = db.Info.Version;
        db.Save();

        Assert.Equal(v1 + 1, db.Info.Version);
    }

    [Fact]
    public void Persistence_SurvivesReload()
    {
        var db = CreateAndLoad();
        db.Import("""rule Persisted { strings: $a = "PERSIST-ME" condition: $a }""");

        var db2 = new SignatureDatabase(db.FilePath);
        db2.Load();

        Assert.Contains(db2.Rules, r => r.Id == "YARA-Persisted");
    }

    [Fact]
    public void Whitelist_ExactFileAndDirectoryPrefix()
    {
        var db = CreateAndLoad();
        var file = _ws.WriteFile("app.exe", "x");
        var dir = _ws.GetPath("build");
        Directory.CreateDirectory(dir);

        db.AddWhitelist(file, "自家程序");

        Assert.True(db.IsWhitelisted(file));
        Assert.True(db.IsWhitelisted(file.ToUpperInvariant()));
        Assert.False(db.IsWhitelisted(_ws.GetPath("other.exe")));

        db.AddWhitelist(dir, "构建目录");
        Assert.True(db.IsWhitelisted(Path.Combine(dir, "sub", "x.dll")));
        Assert.False(db.IsWhitelisted(_ws.GetPath("build-sibling", "x.dll")));
    }

    [Fact]
    public void Whitelist_PersistsAndCanBeRemoved()
    {
        var db = CreateAndLoad();
        var file = _ws.WriteFile("keep.exe", "x");
        db.AddWhitelist(file, "reason");

        var db2 = new SignatureDatabase(db.FilePath);
        db2.Load();
        Assert.True(db2.IsWhitelisted(file));

        Assert.True(db2.RemoveWhitelist(file));
        Assert.False(db2.IsWhitelisted(file));
    }

    [Fact]
    public void ChangedEvent_FiresOnImport()
    {
        var db = CreateAndLoad();
        var fired = 0;
        db.Changed += (_, _) => fired++;

        db.Import("""rule EventTest { strings: $a = "EVENT-MARKER" condition: $a }""");

        Assert.True(fired > 0);
    }
}

public class SignatureValidatorTests
{
    private static SignatureRule Rule(SignatureKind kind, string pattern) => new()
    {
        Id = "T", Name = "t", Kind = kind, Pattern = pattern
    };

    [Fact]
    public void ValidSha256_Passes() =>
        Assert.True(SignatureValidator.IsValid(Rule(SignatureKind.Sha256, new string('a', 64))));

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")]
    public void InvalidSha256_Fails(string pattern) =>
        Assert.False(SignatureValidator.IsValid(Rule(SignatureKind.Sha256, pattern)));

    [Fact]
    public void InvalidHex_OddDigits_Fails() =>
        Assert.False(SignatureValidator.IsValid(Rule(SignatureKind.HexPattern, "41 4")));

    [Fact]
    public void ShortPattern_ProducesWarningNotError()
    {
        var issues = SignatureValidator.Validate(Rule(SignatureKind.TextPattern, "abc"));

        Assert.DoesNotContain(issues, i => i.IsError);
        Assert.Contains(issues, i => i.Message.Contains("过短"));
    }

    [Fact]
    public void InvalidRegex_Fails() =>
        Assert.False(SignatureValidator.IsValid(Rule(SignatureKind.Regex, "([unclosed")));

    [Fact]
    public void InvalidYara_Fails() =>
        Assert.False(SignatureValidator.IsValid(Rule(SignatureKind.Yara, "not yara at all")));

    [Fact]
    public void EmptyId_Fails()
    {
        var rule = Rule(SignatureKind.TextPattern, "ABCDEFGH");
        rule.Id = "";

        Assert.False(SignatureValidator.IsValid(rule));
    }
}

public class SignatureExtractorTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    [Fact]
    public void Extract_TextFile_ProducesHashRuleAndStrings()
    {
        var path = _ws.WriteFile("sample.bin", "ABCDEFGH-SPECIFIC-MARKER-XYZ and more content here");

        var result = SignatureExtractor.Extract(path);

        Assert.Equal(64, result.Sha256.Length);
        Assert.Contains(result.Rules, r => r.Kind == SignatureKind.Sha256);
        Assert.Contains(result.Rules, r => r.Kind == SignatureKind.TextPattern);
        Assert.All(result.Rules, r => Assert.Equal("extractor", r.Source));
    }

    [Fact]
    public void Extract_RespectsOptions()
    {
        var path = _ws.WriteFile("sample.bin", "SOME-UNIQUE-STRING-HERE");

        var result = SignatureExtractor.Extract(path, new ExtractionOptions
        {
            IncludeSha256 = false,
            IncludeStrings = false,
            IncludePeTraits = false
        });

        Assert.Empty(result.Rules);
    }

    [Fact]
    public void ExtractStrings_FindsAsciiRuns()
    {
        // 注意：这里必须真的插入 NUL 字节，否则整串都是一段可打印字符串。
        var data = new List<byte>();
        data.AddRange(Encoding.ASCII.GetBytes("short"));
        data.Add(0);
        data.AddRange(Encoding.ASCII.GetBytes("LONGER-STRING-HERE"));
        data.Add(0);
        data.AddRange(Encoding.ASCII.GetBytes("ab"));

        var strings = SignatureExtractor.ExtractStrings(data.ToArray(), minLength: 8).ToList();

        Assert.Contains("LONGER-STRING-HERE", strings);
        Assert.DoesNotContain("short", strings);
    }

    [Fact]
    public void Extract_MinLengthIsHonoured()
    {
        var data = new List<byte>();
        data.AddRange(Encoding.ASCII.GetBytes("12345678"));
        data.Add(0);

        Assert.Single(SignatureExtractor.ExtractStrings(data.ToArray(), minLength: 8));
        Assert.Empty(SignatureExtractor.ExtractStrings(data.ToArray(), minLength: 9));
    }

    [Fact]
    public void Extract_FiltersCompilerGeneratedNames()
    {
        // 回归测试：提取器曾把 .NET 编译器生成的类型名/后备字段当成特征，
        // 这些名字跨构建都会变，用作检测特征毫无意义。
        var content = string.Join("\x00", new[]
        {
            "AvFramework.Core.RealTime.FileSystemWatcherRealTimeProtection",
            "<AutoQuarantineOnlyInAllowedRoots>k__BackingField",
            "<ScanAsync>g__RecordEnumerationError|0",
            "ZZ-REAL-DISTINCTIVE-MARKER-12345"
        });
        var bytes = Encoding.ASCII.GetBytes(content);
        var path = _ws.GetPath("noise.bin");
        File.WriteAllBytes(path, bytes);

        var result = SignatureExtractor.Extract(path);
        var patterns = result.Rules.Where(r => r.Kind == SignatureKind.TextPattern)
            .Select(r => r.Pattern).ToList();

        Assert.DoesNotContain(patterns, p => p.Contains("k__BackingField"));
        Assert.DoesNotContain(patterns, p => p.Contains("g__"));
        Assert.DoesNotContain(patterns, p => p.StartsWith("AvFramework.Core."));
        Assert.Contains(patterns, p => p.Contains("REAL-DISTINCTIVE-MARKER"));
    }

    [Fact]
    public void Extract_MissingFile_Throws()
    {
        Assert.Throws<FileNotFoundException>(() => SignatureExtractor.Extract(_ws.GetPath("nope.bin")));
    }

    [Fact]
    public void Extract_NonPe_ReportsNotPe()
    {
        var path = _ws.WriteFile("plain.txt", "not a pe file at all");

        var result = SignatureExtractor.Extract(path);

        Assert.False(result.IsPe);
    }

    [Fact]
    public void Extract_RealPeFile_DetectsSections()
    {
        // 用当前进程可执行文件当作真实 PE 样本。
        // 注意：.NET 程序集的位数取决于构建配置（AnyCPU 在本机被编译为 x86），
        // 因此这里只断言"是 PE 且有节区"，不断言具体位数。
        var pe = typeof(SignatureExtractorTests).Assembly.Location;

        var info = PeInspector.Inspect(File.ReadAllBytes(pe));

        Assert.True(info.IsPe);
        Assert.True(info.SectionCount > 0);
        Assert.NotEmpty(info.Sections);
        Assert.Contains(".text", info.Sections);
    }

    [Fact]
    public void PeInspector_ReportsConsistentBitnessForKnownMachineType()
    {
        // 用真实的 x64 系统文件验证 64 位判定（System32 下的 DLL 一定是 x64）。
        var candidate = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        if (!File.Exists(candidate))
        {
            return; // 极端环境跳过
        }

        var info = PeInspector.Inspect(File.ReadAllBytes(candidate));

        Assert.True(info.IsPe);
        Assert.True(info.Is64Bit);
        Assert.Equal("x64", info.Machine);
    }

    [Fact]
    public void PeInspector_GarbageInput_ReturnsNotPe()
    {
        Assert.False(PeInspector.Inspect(new byte[] { 1, 2, 3 }).IsPe);
        Assert.False(PeInspector.Inspect(Encoding.ASCII.GetBytes("MZ")).IsPe);
        Assert.False(PeInspector.Inspect(Array.Empty<byte>()).IsPe);
    }

    [Fact]
    public void Extract_GeneratedRulesAreValid()
    {
        var path = _ws.WriteFile("sample.bin", "UNIQUE-EXTRACTABLE-CONTENT-12345");

        var result = SignatureExtractor.Extract(path);

        Assert.All(result.Rules, r => Assert.True(SignatureValidator.IsValid(r),
            $"提取的规则应通过校验：{r.Id}"));
    }

    [Fact]
    public void Extract_MaxStringsIsRespected()
    {
        var sb = new StringBuilder();
        for (var i = 0; i < 50; i++)
        {
            sb.Append("STRING-NUMBER-").Append(i).Append("-UNIQUE-XXX\x00");
        }
        var path = _ws.WriteFile("many.bin", sb.ToString());

        var result = SignatureExtractor.Extract(path, new ExtractionOptions { MaxStrings = 3 });

        Assert.Equal(3, result.Rules.Count(r => r.Kind == SignatureKind.TextPattern));
    }
}
