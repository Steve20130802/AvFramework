using AvFramework.Core.Models;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

public class SignatureStoreTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    [Fact]
    public void Load_WhenFileMissing_WritesEmbeddedSample()
    {
        var path = _ws.GetPath("signatures.json");
        var store = new JsonSignatureStore(path);

        store.Load();

        Assert.True(File.Exists(path));
        Assert.NotEmpty(store.Rules);
        Assert.Contains(store.Rules, r => r.Id == "DEMO-HASH-SAMPLE");
    }

    [Fact]
    public void Load_ParsesAllRuleKinds()
    {
        var store = new JsonSignatureStore(_ws.GetPath("signatures.json"));

        store.Load();

        var kinds = store.Rules.Select(r => r.Kind).Distinct().ToList();
        Assert.Contains(SignatureKind.Sha256, kinds);
        Assert.Contains(SignatureKind.HexPattern, kinds);
        Assert.Contains(SignatureKind.TextPattern, kinds);
        Assert.Contains(SignatureKind.Regex, kinds);
    }

    [Fact]
    public void EmbeddedHashRule_MatchesRealSha256OfSample()
    {
        // 防止示例里写死一个对不上的哈希，导致“哈希规则命中”名存实亡。
        var store = new JsonSignatureStore(_ws.GetPath("signatures.json"));
        store.Load();
        var expected = store.Rules.Single(r => r.Id == "DEMO-HASH-SAMPLE").Pattern;

        var sample = _ws.WriteFile("hash-demo.bin", "AVFRAMEWORK-DEMO-HASH-SAMPLE-v1");
        var data = File.ReadAllBytes(sample);
        var actual = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Reload_PicksUpEditedFile()
    {
        var path = _ws.GetPath("signatures.json");
        File.WriteAllText(path, """
            [
              { "id": "X1", "name": "自定义", "kind": "TextPattern", "pattern": "CUSTOM", "enabled": true }
            ]
            """);
        var store = new JsonSignatureStore(path);
        store.Load();
        Assert.Single(store.Rules);

        File.WriteAllText(path, """
            [
              { "id": "X1", "name": "自定义", "kind": "TextPattern", "pattern": "CUSTOM", "enabled": true },
              { "id": "X2", "name": "第二条", "kind": "Regex", "pattern": "abc", "enabled": true }
            ]
            """);
        store.Reload();

        Assert.Equal(2, store.Rules.Count);
    }

    [Fact]
    public void Load_AcceptCommentsAndTrailingCommas()
    {
        var path = _ws.GetPath("signatures.json");
        File.WriteAllText(path, """
            [
              // 注释应被忽略
              { "id": "C1", "name": "注释规则", "kind": "TextPattern", "pattern": "A", "enabled": true, },
            ]
            """);

        var store = new JsonSignatureStore(path);
        store.Load();

        Assert.Single(store.Rules);
    }
}
