using System.Net;
using System.Text;
using Xunit;
using AvFramework.Core;
using AvFramework.Core.Cloud;
using AvFramework.Core.Guard;
using AvFramework.Core.Models;
using AvFramework.Core.Notifications;
using AvFramework.Core.Settings;
using AvFramework.Core.Signatures;

namespace AvFramework.Core.Tests;

/// <summary>个人静默守护：统计与周报。</summary>
public sealed class GuardServiceTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void RecordsCounters_AndBuildsDigest()
    {
        using var ws = new TempWorkspace();
        var now = T0;
        var service = new GuardService(new GuardStatsStore(ws.GetPath("guard-stats.json")),
            TimeSpan.FromDays(7), () => now);

        service.RecordScan(120);
        service.RecordScan(30);
        service.RecordUsbScan(15, 1);
        service.RecordThreat(Detection("Signature", "Trojan.X", "a.exe"), quarantined: true);
        service.RecordThreat(Detection("Heuristic", "可疑文件", "b.ps1"), quarantined: false);

        var digest = service.BuildDigest();

        Assert.Equal(2, digest.Scans);
        Assert.Equal(165, digest.FilesScanned); // 120 + 30 + U 盘 15
        Assert.Equal(1, digest.UsbScans);
        Assert.Equal(2, digest.TotalThreats);
        Assert.Equal(1, digest.Quarantined);
        Assert.Equal(1, digest.AlertsOnly);
        Assert.Contains("扫描次数：2", digest.FullText);
        Assert.Contains("U 盘扫描：1", digest.FullText);
        Assert.Contains("发现威胁：2", digest.FullText);
    }

    [Fact]
    public void NoActivity_MeansNoDigest()
    {
        using var ws = new TempWorkspace();
        var now = T0;
        var service = new GuardService(new GuardStatsStore(ws.GetPath("g.json")),
            TimeSpan.FromDays(7), () => now);

        now = T0.AddDays(30);

        Assert.False(service.IsDigestDue());
        Assert.Null(service.TryEmitDigest());
    }

    [Fact]
    public void DigestBecomesDueAfterInterval_ThenResetsPeriod()
    {
        using var ws = new TempWorkspace();
        var now = T0;
        var service = new GuardService(new GuardStatsStore(ws.GetPath("g.json")),
            TimeSpan.FromDays(7), () => now);

        service.RecordScan(10);
        Assert.False(service.IsDigestDue());

        now = T0.AddDays(8);
        Assert.True(service.IsDigestDue());

        var digest = service.TryEmitDigest();
        Assert.NotNull(digest);
        Assert.Equal(1, digest!.Scans);
        Assert.Equal(now, digest.To);

        // 生成后进入新周期：计数清零、不再到期。
        Assert.False(service.IsDigestDue());
        Assert.Equal(0, service.BuildDigest().Scans);
    }

    [Fact]
    public void StatsPersistAcrossInstances()
    {
        using var ws = new TempWorkspace();
        var path = ws.GetPath("guard-stats.json");
        var now = T0;

        var first = new GuardService(new GuardStatsStore(path), TimeSpan.FromDays(7), () => now);
        first.RecordScan(5);
        first.RecordThreat(Detection("Signature", "R", "x.exe"), quarantined: false);
        first.Flush();
        first.Dispose();

        var second = new GuardService(new GuardStatsStore(path), TimeSpan.FromDays(7), () => now);
        var digest = second.BuildDigest();
        Assert.Equal(1, digest.Scans);
        Assert.Equal(1, digest.TotalThreats);
    }

    [Fact]
    public void DescribeState_MentionsCounts()
    {
        using var ws = new TempWorkspace();
        var service = new GuardService(new GuardStatsStore(ws.GetPath("g.json")));
        service.RecordScan(42);

        var text = service.DescribeState();

        Assert.Contains("扫描 1 次", text);
        Assert.Contains("42", text);
    }

    private static Detection Detection(string engine, string ruleName, string fileName) => new()
    {
        FilePath = Path.Combine(@"C:\demo\", fileName),
        RuleId = "R-" + ruleName,
        RuleName = ruleName,
        Engine = engine,
        Severity = ThreatSeverity.High
    };
}

/// <summary>U 盘接入监视（注入驱动器列表，不依赖真实 U 盘）。</summary>
public sealed class UsbDriveWatcherTests
{
    [Fact]
    public void Start_SeedsExistingDrives_WithoutFiring()
    {
        var drives = new List<string> { @"E:\" };
        using var watcher = new UsbDriveWatcher(() => drives.ToList());
        var events = new List<string>();
        watcher.DriveArrived += (_, e) => events.Add(e.RootPath);

        watcher.Start();

        Assert.Empty(events);
        Assert.Single(watcher.KnownDrives);
    }

    [Fact]
    public void NewDrive_RaisesEventOnce()
    {
        var drives = new List<string> { @"E:\" };
        using var watcher = new UsbDriveWatcher(() => drives.ToList());
        var events = new List<string>();
        watcher.DriveArrived += (_, e) => events.Add(e.RootPath);
        watcher.Start();

        drives.Add(@"F:\");
        watcher.PollOnce();
        watcher.PollOnce();

        Assert.Single(events);
        Assert.Equal(@"F:\", events[0]);
    }

    [Fact]
    public void RemovedAndReinsertedDrive_RaisesAgain()
    {
        var drives = new List<string> { @"E:\" };
        using var watcher = new UsbDriveWatcher(() => drives.ToList());
        var events = new List<string>();
        watcher.DriveArrived += (_, e) => events.Add(e.RootPath);
        watcher.Start();

        drives.Add(@"F:\");
        watcher.PollOnce();
        Assert.Single(events);

        drives.Remove(@"F:\");
        watcher.PollOnce();

        drives.Add(@"F:\");
        watcher.PollOnce();
        Assert.Equal(2, events.Count);
    }

    [Fact]
    public void GetRemovableDrives_DoesNotThrow()
    {
        // 真实环境里可能一个可移动盘都没有；这个调用不允许抛异常。
        var drives = UsbDriveWatcher.GetRemovableDrives();
        Assert.NotNull(drives);
    }
}

/// <summary>恶意哈希源（MalwareBazaar）解析与规则生成。</summary>
public sealed class MalwareHashFeedTests
{
    private const string Hash1 = "8f14e45fceea167a5a36dedd4bea2543c1b1a9f0f8f8c0e6c1a1b1c1d1e1f1a1";
    private const string Hash2 = "9a25f56adffb278b6b47efee5cfb3654d2c2b0a1a9a9d1f7d2b2c2d2e2f2a2b2";

    [Fact]
    public async Task ParsesSamples_AndBuildsHashRules()
    {
        const string json = """
        {
          "query_status": "ok",
          "data": [
            {
              "sha256_hash": "8f14e45fceea167a5a36dedd4bea2543c1b1a9f0f8f8c0e6c1a1b1c1d1e1f1a1",
              "signature": "Emotet",
              "tags": ["exe", "dropper"],
              "file_type": "exe",
              "first_seen": "2026-12-01 10:00:00"
            },
            {
              "sha256_hash": "9a25f56adffb278b6b47efee5cfb3654d2c2b0a1a9a9d1f7d2b2c2d2e2f2a2b2",
              "signature": "",
              "tags": ["js"],
              "file_type": "js"
            }
          ]
        }
        """;

        var handler = new StubHttpHandler(_ => Json(json));
        var importer = new MalwareHashFeedImporter(new HttpClient(handler), "auth-key");

        var result = await importer.FetchRecentAsync();

        Assert.True(result.Ok, result.Message);
        Assert.Equal(2, result.Samples.Count);
        Assert.Equal(2, result.Rules.Count);

        var first = result.Rules[0];
        Assert.Equal(SignatureKind.Sha256, first.Kind);
        Assert.Equal(Hash1, first.Pattern);
        Assert.Equal("MB-" + Hash1[..16], first.Id);
        Assert.Equal("MalwareBazaar", first.Source);
        Assert.Contains("Emotet", first.Name);
        Assert.Contains("dropper", first.Tags);
        Assert.Equal(ThreatSeverity.High, first.Severity);

        // 没有 signature 时用 tags 兜底命名。
        Assert.Contains("js", result.Rules[1].Name);
    }

    [Fact]
    public async Task MissingAuthKey_ReturnsErrorWithoutRequest()
    {
        var handler = new StubHttpHandler(_ => Json("{}"));
        var importer = new MalwareHashFeedImporter(new HttpClient(handler), "");

        var result = await importer.FetchRecentAsync();

        Assert.False(result.Ok);
        Assert.Contains("Auth-Key", result.Message);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Unauthorized_ReturnsError()
    {
        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));
        var importer = new MalwareHashFeedImporter(new HttpClient(handler), "bad");

        var result = await importer.FetchRecentAsync();

        Assert.False(result.Ok);
        Assert.Contains("Auth-Key", result.Message);
    }

    [Fact]
    public async Task LimitIsRespected()
    {
        var builder = new StringBuilder();
        for (var i = 0; i < 10; i++)
        {
            if (i > 0)
            {
                builder.Append(',');
            }

            var hash = i.ToString("D2") + new string('a', 62);
            builder.Append($"{{\"sha256_hash\":\"{hash}\",\"signature\":\"S{i}\",\"tags\":[]}}");
        }

        var json = "{\"query_status\":\"ok\",\"data\":[" + builder + "]}";
        var handler = new StubHttpHandler(_ => Json(json));
        var importer = new MalwareHashFeedImporter(new HttpClient(handler), "k");

        var result = await importer.FetchRecentAsync(limit: 3);

        Assert.True(result.Ok, result.Message);
        Assert.Equal(3, result.Samples.Count);
    }

    [Fact]
    public void GeneratedHashRule_MatchesExactFile()
    {
        using var ws = new TempWorkspace();
        var content = "an exact-malware-sample-content";
        var path = ws.WriteFile("sample.bin", content);
        var sha = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();

        var rule = MalwareHashFeedImporter.ToRule(new MalwareHashSample
        {
            Sha256 = sha,
            Signature = "Test.Malware",
            Tags = new[] { "test" }
        });

        var detection = StreamingSignatureMatcher.MatchFile(path, new[] { rule }, 1024 * 1024);

        Assert.NotNull(detection);
        Assert.Contains("Test.Malware", detection!.RuleName);
    }

    private static HttpResponseMessage Json(string json) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json")
    };

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        public List<HttpRequestMessage> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(_responder(request));
        }
    }
}

/// <summary>个人静默守护预设：确认"安静"与"不误伤"两条性质。</summary>
public sealed class PersonalGuardPresetTests : IDisposable
{
    private readonly TempWorkspace _ws = new();
    private readonly string _dataRoot;
    private readonly AvFrameworkServices _services;

    public PersonalGuardPresetTests()
    {
        _dataRoot = _ws.GetPath("..", "avfw-guard-data-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_dataRoot);

        // 预设会打开 U 盘监视；测试环境里先关掉，避免轮询真实光驱/读卡器。
        new AppSettingsStore(Path.Combine(_dataRoot, "settings.json"))
            .Save(new AppSettings { MonitorUsb = false });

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
    public void Preset_SetsSilentGuard_ButHeuristicStaysAlertOnly()
    {
        _services.ApplyPersonalGuardPreset();
        var settings = _services.Settings;

        Assert.True(settings.PersonalGuardEnabled);
        Assert.True(settings.AutoQuarantine);
        // 真实目录允许自动处置——但只对"高置信结论"。
        Assert.False(settings.AutoQuarantineOnlyInDemoDirs);
        Assert.False(settings.AutoQuarantineHeuristics);
        Assert.Equal(NotificationVerbosity.Silent, settings.NotificationVerbosity);
        Assert.True(settings.MonitorUsb);
        Assert.True(settings.StartRealTimeOnLaunch);
        Assert.NotEmpty(settings.RealTimePaths);
    }

    [Fact]
    public void Preset_StillProtectsDataRoot_AndKeepsHeuristicNonQuarantinable()
    {
        _services.ApplyPersonalGuardPreset();

        // 自身数据目录仍然排除（特征库文件包含规则文本，否则会自我告警成环）。
        Assert.True(_services.RealTime.Settings.IsExcluded(
            Path.Combine(_dataRoot, "signatures.json")));

        // 关键安全性质：启发式结论永远不允许自动隔离，即使预设放开了真实目录。
        var heuristics = _services.Heuristics;
        Assert.False(heuristics.Options.AllowAutoQuarantine);

        // 签名规则的 Detection 默认允许处置。
        Assert.True(new Detection { Engine = "Signature" }.AutoQuarantineAllowed);
    }

    [Fact]
    public void Preset_IsPersisted()
    {
        _services.ApplyPersonalGuardPreset();

        var reloaded = new AppSettingsStore(Path.Combine(_dataRoot, "settings.json")).Load();

        Assert.True(reloaded.PersonalGuardEnabled);
        Assert.True(reloaded.MonitorUsb);
        Assert.Equal(NotificationVerbosity.Silent, reloaded.NotificationVerbosity);
    }

    [Fact]
    public void GuardSettings_RoundTripThroughStore()
    {
        var store = new AppSettingsStore(_ws.GetPath("settings2.json"));
        store.Save(new AppSettings
        {
            PersonalGuardEnabled = true,
            MonitorDownloads = true,
            MonitorUsb = true,
            GuardDigestDays = 3
        });

        var loaded = store.Load();

        Assert.True(loaded.PersonalGuardEnabled);
        Assert.True(loaded.MonitorDownloads);
        Assert.True(loaded.MonitorUsb);
        Assert.Equal(3, loaded.GuardDigestDays);
    }
}
