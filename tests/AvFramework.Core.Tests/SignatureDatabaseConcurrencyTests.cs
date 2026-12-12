using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// 首次运行并发初始化特征库的回归测试。
///
/// 真实场景：用户双击界面时，命令行工具（或另一个实例）也在启动，
/// 两个进程同时发现 signatures.json 不存在并尝试写入内置库——
/// 早期实现直接 File.WriteAllText，后启动的进程会因文件被占用而崩溃。
/// </summary>
public sealed class SignatureDatabaseConcurrencyTests
{
    [Fact]
    public async Task ConcurrentFirstLoad_DoesNotThrow_AndProducesValidDatabase()
    {
        using var workspace = new TempWorkspace();
        var path = workspace.GetPath("signatures.json");

        var tasks = Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() =>
            {
                var database = new SignatureDatabase(path);
                database.Load();
                return database.Rules.Count;
            }))
            .ToArray();

        var counts = await Task.WhenAll(tasks);

        Assert.All(counts, count => Assert.True(count > 0, "内置库应至少包含演示规则"));

        // 文件必须完整可读（不能是半个 JSON）。
        var reloaded = new SignatureDatabase(path);
        reloaded.Load();
        Assert.True(reloaded.Rules.Count > 0);
        Assert.NotNull(reloaded.Info);
    }

    [Fact]
    public void ExistingDatabase_IsNotOverwritten()
    {
        using var workspace = new TempWorkspace();
        var path = workspace.GetPath("signatures.json");

        var first = new SignatureDatabase(path);
        first.Load();
        var originalLength = new FileInfo(path).Length;

        // 再加载一次不应重写（否则用户改过的库会被内置库覆盖）。
        var second = new SignatureDatabase(path);
        second.Load();

        Assert.Equal(originalLength, new FileInfo(path).Length);
    }
}
