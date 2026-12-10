using AvFramework.Core.Models;
using AvFramework.Core.Quarantine;
using AvFramework.Core.RealTime;
using AvFramework.Core.Scanning;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// 实时防护（自动防护）测试。使用真实 FileSystemWatcher，因此每个测试都留出等待时间；
/// 在文件系统监控不可用的环境（例如某些 CI 容器）中这些测试可能不稳定，故给足超时。
/// </summary>
public class RealTimeProtectionTests : IDisposable
{
    private const string Marker = "AVFRAMEWORK-DEMO-THREAT-BETA";
    private const int WaitMs = 8000;

    private readonly TempWorkspace _ws = new();
    private readonly RecordingLogger _logger = new();

    public void Dispose() => _ws.Dispose();

    private IFileAnalyzer CreateAnalyzer() =>
        new SignatureFileAnalyzer(new MemStore(new List<SignatureRule>
        {
            new()
            {
                Id = "T", Name = "测试威胁", Kind = SignatureKind.TextPattern,
                Pattern = Marker, Severity = ThreatSeverity.High
            }
        }));

    private sealed class MemStore : ISignatureStore
    {
        public MemStore(IReadOnlyList<SignatureRule> rules) => Rules = rules;
        public IReadOnlyList<SignatureRule> Rules { get; }
        public string FilePath => "<mem>";
        public void Load() { }
        public void Reload() { }
    }

    private static async Task<bool> WaitForAsync(Func<bool> condition, int timeoutMs = WaitMs)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }

            await Task.Delay(50);
        }

        return condition();
    }

    [Fact]
    public void Settings_DefaultAutoQuarantineIsOn()
    {
        using var protection = new FileSystemWatcherRealTimeProtection(new[] { CreateAnalyzer() }, null, _logger);

        Assert.True(protection.Settings.AutoQuarantine);
    }

    [Fact]
    public async Task AutoQuarantine_OnByDefault_RemovesThreatFileAndRaisesEvent()
    {
        var watchDir = _ws.GetPath("watch");
        Directory.CreateDirectory(watchDir);
        var quarantine = new QuarantineService(_ws.GetPath("q"), _logger);

        // 自动隔离现在受“受控目录”保护约束（防止误伤真实文件），
        // 因此这里显式把监控目录声明为受控目录。
        using var protection = new FileSystemWatcherRealTimeProtection(
            new[] { CreateAnalyzer() }, quarantine, _logger,
            new RealTimeSettings
            {
                AutoQuarantine = true,
                DebounceMs = 0,
                AutoQuarantineOnlyInAllowedRoots = true,
                AllowedQuarantineRoots = new List<string> { watchDir }
            });

        RealTimeThreatEventArgs? captured = null;
        var fired = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        protection.ThreatDetected += (_, e) =>
        {
            captured = e;
            fired.TrySetResult(true);
        };

        protection.Start(new[] { watchDir });

        await Task.Delay(500); // 等 watcher 就绪
        var threat = Path.Combine(watchDir, "evil.bin");
        File.WriteAllText(threat, "x:" + Marker + ":y");

        var signaled = await Task.WhenAny(fired.Task, Task.Delay(WaitMs)) == fired.Task;

        Assert.True(signaled, "未在超时内收到威胁事件");
        Assert.NotNull(captured);
        Assert.True(captured!.Quarantined, "默认应自动隔离");
        await WaitForAsync(() => !File.Exists(threat));
        Assert.False(File.Exists(threat), "自动隔离后原文件应消失");
        Assert.Contains(quarantine.GetItems(), i => i.FileName == "evil.bin");
    }

    [Fact]
    public async Task AutoQuarantine_WhenDisabled_LeavesFileAndReportsUnquarantined()
    {
        var watchDir = _ws.GetPath("watch2");
        Directory.CreateDirectory(watchDir);
        var quarantine = new QuarantineService(_ws.GetPath("q2"), _logger);

        using var protection = new FileSystemWatcherRealTimeProtection(
            new[] { CreateAnalyzer() }, quarantine, _logger,
            new RealTimeSettings { AutoQuarantine = false, DebounceMs = 0 });

        var fired = new TaskCompletionSource<RealTimeThreatEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        protection.ThreatDetected += (_, e) => fired.TrySetResult(e);

        protection.Start(new[] { watchDir }, autoQuarantine: false);

        await Task.Delay(500);
        var threat = Path.Combine(watchDir, "keep.bin");
        File.WriteAllText(threat, "x:" + Marker + ":y");

        var completed = await Task.WhenAny(fired.Task, Task.Delay(WaitMs));
        Assert.Same(fired.Task, completed);

        var args = await fired.Task;
        Assert.False(args.Quarantined, "关闭自动隔离后不应隔离");
        Assert.True(File.Exists(threat), "文件应保留，等待用户手动处理");
        Assert.DoesNotContain(quarantine.GetItems(), i => i.FileName == "keep.bin");
    }

    [Fact]
    public async Task BenignFile_DoesNotRaiseThreatEvent()
    {
        var watchDir = _ws.GetPath("watch3");
        Directory.CreateDirectory(watchDir);

        using var protection = new FileSystemWatcherRealTimeProtection(
            new[] { CreateAnalyzer() }, null, _logger, new RealTimeSettings { DebounceMs = 0 });

        var raised = false;
        protection.ThreatDetected += (_, _) => raised = true;

        protection.Start(new[] { watchDir });
        await Task.Delay(500);

        File.WriteAllText(Path.Combine(watchDir, "benign.txt"), "totally harmless content");
        await Task.Delay(1500);

        Assert.False(raised);
    }

    [Fact]
    public void Start_WithNonExistentDirectory_IsNotRunning()
    {
        using var protection = new FileSystemWatcherRealTimeProtection(new[] { CreateAnalyzer() }, null, _logger);

        protection.Start(new[] { _ws.GetPath("does-not-exist") });

        Assert.False(protection.IsRunning);
        Assert.Empty(protection.WatchedPaths);
    }

    [Fact]
    public void Stop_ClearsRunningState()
    {
        var watchDir = _ws.GetPath("watch4");
        Directory.CreateDirectory(watchDir);

        using var protection = new FileSystemWatcherRealTimeProtection(new[] { CreateAnalyzer() }, null, _logger);
        protection.Start(new[] { watchDir });
        Assert.True(protection.IsRunning);

        protection.Stop();

        Assert.False(protection.IsRunning);
    }

    [Fact]
    public void Start_WithExplicitAutoQuarantine_OverridesSettings()
    {
        using var protection = new FileSystemWatcherRealTimeProtection(
            new[] { CreateAnalyzer() }, null, _logger,
            new RealTimeSettings { AutoQuarantine = true });

        var dir = _ws.GetPath("watch5");
        Directory.CreateDirectory(dir);

        protection.Start(new[] { dir }, autoQuarantine: false);

        Assert.False(protection.Settings.AutoQuarantine);
        protection.Stop();
    }

    [Fact]
    public void MaxConcurrentAnalyzes_IsRespectedInSettings()
    {
        using var protection = new FileSystemWatcherRealTimeProtection(
            new[] { CreateAnalyzer() }, null, _logger,
            new RealTimeSettings { MaxConcurrentAnalyzes = 2 });

        Assert.Equal(2, protection.Settings.MaxConcurrentAnalyzes);
    }
}
