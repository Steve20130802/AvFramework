using AvFramework.Core.Models;
using AvFramework.Core.RealTime;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// 自动隔离的安全护栏测试。
///
/// 背景：项目内置的是**演示特征库**。若对真实用户目录（下载/文档/缓存）启用自动隔离，
/// 会把用户的真实文件误隔离——这在实际测试中确实发生过（误隔离了构建产物与音乐缓存）。
/// 因此自动隔离必须默认限制在“受控目录”内。
/// </summary>
public class AutoQuarantineSafetyTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    [Fact]
    public void DefaultSettings_RestrictAutoQuarantineToAllowedRoots()
    {
        var settings = new RealTimeSettings();

        Assert.True(settings.AutoQuarantineOnlyInAllowedRoots,
            "默认必须限制自动隔离范围，否则会误伤真实文件");
    }

    [Fact]
    public void EmptyAllowList_DisallowsEverything()
    {
        var settings = new RealTimeSettings { AllowedQuarantineRoots = new List<string>() };

        Assert.False(settings.IsAutoQuarantineAllowed(_ws.GetPath("anything.bin")));
        Assert.False(settings.IsAutoQuarantineAllowed(@"C:\Users\Someone\Downloads\x.bin"));
    }

    [Fact]
    public void FileInsideAllowedRoot_IsAllowed()
    {
        var root = _ws.GetPath("demo");
        Directory.CreateDirectory(root);
        var settings = new RealTimeSettings { AllowedQuarantineRoots = new List<string> { root } };

        Assert.True(settings.IsAutoQuarantineAllowed(Path.Combine(root, "evil.bin")));
        Assert.True(settings.IsAutoQuarantineAllowed(Path.Combine(root, "sub", "evil.bin")));
    }

    [Fact]
    public void FileOutsideAllowedRoot_IsRejected()
    {
        var root = _ws.GetPath("demo");
        Directory.CreateDirectory(root);
        var settings = new RealTimeSettings { AllowedQuarantineRoots = new List<string> { root } };

        Assert.False(settings.IsAutoQuarantineAllowed(_ws.GetPath("outside.bin")));
        Assert.False(settings.IsAutoQuarantineAllowed(Path.Combine(_ws.Root, "demo-sibling", "x.bin")));
        Assert.False(settings.IsAutoQuarantineAllowed(@"C:\Users\Someone\Documents\report.docx"));
    }

    [Fact]
    public void SimilarPrefixDirectory_IsNotTreatedAsInside()
    {
        // "demo-evil" 不能被误判为位于 "demo" 之内（避免前缀匹配漏洞）。
        var root = _ws.GetPath("demo");
        Directory.CreateDirectory(root);
        var settings = new RealTimeSettings { AllowedQuarantineRoots = new List<string> { root } };

        Assert.False(settings.IsAutoQuarantineAllowed(Path.Combine(_ws.Root, "demo-evil", "x.bin")));
        Assert.False(settings.IsAutoQuarantineAllowed(Path.Combine(_ws.Root, "demo2", "x.bin")));
    }

    [Fact]
    public void ExplicitOptOut_AllowsEverything()
    {
        // 明确关闭保护时才允许任意路径（用户自担风险）。
        var settings = new RealTimeSettings
        {
            AutoQuarantineOnlyInAllowedRoots = false,
            AllowedQuarantineRoots = new List<string>()
        };

        Assert.True(settings.IsAutoQuarantineAllowed(@"C:\Users\Someone\Downloads\x.bin"));
    }

    [Fact]
    public void AllowedRootItself_IsAllowed()
    {
        var root = _ws.GetPath("demo");
        Directory.CreateDirectory(root);
        var settings = new RealTimeSettings { AllowedQuarantineRoots = new List<string> { root } };

        Assert.True(settings.IsAutoQuarantineAllowed(root));
    }

    [Fact]
    public void AppSettings_DefaultsToDemoOnlyProtection()
    {
        var settings = new AvFramework.Core.Settings.AppSettings();

        Assert.True(settings.AutoQuarantineOnlyInDemoDirs,
            "应用配置默认必须只在演示目录内自动隔离");
    }

    [Fact]
    public void Services_DefaultAllowListDoesNotIncludeUserHomeDirectories()
    {
        var dataRoot = _ws.GetPath("data");
        var services = AvFramework.Core.AvFrameworkServices.CreateDefault(dataRoot);
        try
        {
            var allowed = services.RealTime.Settings.AllowedQuarantineRoots;

            Assert.NotEmpty(allowed);
            var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            foreach (var dir in new[]
                     {
                         Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                         Path.Combine(userProfile, "Downloads"),
                         Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
                     })
            {
                Assert.DoesNotContain(allowed, a => string.Equals(a, dir, StringComparison.OrdinalIgnoreCase));
            }

            // 默认白名单应位于数据目录内
            Assert.All(allowed, a => Assert.StartsWith(
                Path.GetFullPath(dataRoot), Path.GetFullPath(a), StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            services.Dispose();
        }
    }

    [Fact]
    public async Task Realtime_OutsideAllowedRoot_DoesNotQuarantineButStillReports()
    {
        // 端到端验证：受控目录之外即使命中威胁也不会被隔离，但仍会上报事件。
        var watchDir = _ws.GetPath("real-user-dir");
        Directory.CreateDirectory(watchDir);
        var allowedRoot = _ws.GetPath("demo");
        Directory.CreateDirectory(allowedRoot);

        var quarantine = new AvFramework.Core.Quarantine.QuarantineService(_ws.GetPath("q"));
        var store = new InlineStore(new List<SignatureRule>
        {
            new()
            {
                Id = "T", Name = "测试威胁", Kind = SignatureKind.TextPattern,
                Pattern = "AVFRAMEWORK-DEMO-THREAT-BETA", Severity = ThreatSeverity.High
            }
        });

        using var protection = new FileSystemWatcherRealTimeProtection(
            new[] { new AvFramework.Core.Scanning.SignatureFileAnalyzer(store) },
            quarantine,
            null,
            new RealTimeSettings
            {
                AutoQuarantine = true,
                AutoQuarantineOnlyInAllowedRoots = true,
                AllowedQuarantineRoots = new List<string> { allowedRoot },
                DebounceMs = 0
            });

        var fired = new TaskCompletionSource<RealTimeThreatEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        protection.ThreatDetected += (_, e) => fired.TrySetResult(e);

        protection.Start(new[] { watchDir });
        await Task.Delay(500);

        var file = Path.Combine(watchDir, "user-file.bin");
        File.WriteAllText(file, "x:AVFRAMEWORK-DEMO-THREAT-BETA:y");

        var completed = await Task.WhenAny(fired.Task, Task.Delay(8000));
        Assert.Same(fired.Task, completed);

        var args = await fired.Task;
        Assert.False(args.Quarantined, "受控目录之外不得自动隔离");
        Assert.True(File.Exists(file), "真实用户文件必须保留");
        Assert.Empty(quarantine.GetItems());
    }

    private sealed class InlineStore : AvFramework.Core.Signatures.ISignatureStore
    {
        public InlineStore(IReadOnlyList<SignatureRule> rules) => Rules = rules;
        public IReadOnlyList<SignatureRule> Rules { get; }
        public string FilePath => "<mem>";
        public void Load() { }
        public void Reload() { }
    }
}
