using AvFramework.Core;
using AvFramework.Core.Models;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>通过组合根（CreateDefault）跑真实磁盘特征库的端到端流程。</summary>
public class EndToEndTests : IDisposable
{
    private readonly TempWorkspace _ws = new();
    private readonly string _dataRoot;
    private readonly AvFrameworkServices _services;

    public EndToEndTests()
    {
        // 数据目录放在工作目录之外：signatures.json 自己包含演示标记，
        // 若扫描工作目录会把它自身扫出来，干扰断言（这是测试夹具问题，不是产品缺陷）。
        _dataRoot = _ws.GetPath("..", "avfw-data-" + Guid.NewGuid().ToString("N")[..8]);
        _services = AvFrameworkServices.CreateDefault(_dataRoot);
    }

    public void Dispose()
    {
        _services.Dispose();
        _ws.Dispose();
        try
        {
            if (Directory.Exists(_dataRoot))
            {
                Directory.Delete(_dataRoot, true);
            }
        }
        catch
        {
            // 清理失败不影响断言。
        }
    }

    [Fact]
    public async Task ScanQuarantineRestore_RoundTrips()
    {
        var threat = _ws.WriteFile("threat.bin", "header:AVFRAMEWORK-DEMO-THREAT-BETA:footer");
        var originalBytes = File.ReadAllBytes(threat);
        _ws.WriteFile("benign.txt", "totally fine");

        var result = await _services.Scanner.ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 2
        });

        var detection = Assert.Single(result.Detections);
        Assert.Equal("threat.bin", detection.FileName);

        var item = await _services.Quarantine.QuarantineAsync(detection.FilePath, detection);
        Assert.False(File.Exists(threat));

        var restored = await _services.Quarantine.RestoreAsync(item.Id);
        Assert.NotNull(restored);
        Assert.Equal(originalBytes, File.ReadAllBytes(restored!.RestoredPath!));
    }

    [Fact]
    public async Task EnumeratedFailures_AreAuditedToScanLog()
    {
        // 回归测试：无权限/不存在的路径曾被静默跳过，scan.log 里毫无痕迹。
        var result = await _services.Scanner.ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.GetPath("inaccessible") },
            ThreadCount = 1
        });

        Assert.False(result.IsComplete);
        Assert.NotEmpty(result.ErrorDetails);

        var logged = _services.Logger.Tail(LogCategory.Scan, 500);
        Assert.Contains(logged, e => e.Level == "ERROR" && e.Message.Contains("枚举失败"));
        Assert.Contains(logged, e => e.Message.Contains("扫描范围不完整") || e.Level == "ERROR");
    }

    [Fact]
    public async Task ProductionSignatures_DetectAllDemoKinds()
    {
        _ws.WriteFile("text.bin", "x:AVFRAMEWORK-DEMO-THREAT-BETA:x");
        _ws.WriteFile("hex.bin", "x:AVFRAMEWORK-DEMO-THREAT:x");
        _ws.WriteFile("regex.txt", "AVFRAMEWORK-DEMO-REGEX-MARKER");
        _ws.WriteFile("hash.bin", "AVFRAMEWORK-DEMO-HASH-SAMPLE-v1");
        _ws.WriteFile("disabled.txt", "THIS-RULE-IS-DISABLED");

        var result = await _services.Scanner.ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 1
        });

        var names = result.Detections.Select(d => d.FileName).OrderBy(n => n).ToList();
        Assert.Equal(new[] { "hash.bin", "hex.bin", "regex.txt", "text.bin" }, names);
        Assert.DoesNotContain("disabled.txt", names);
    }
}
