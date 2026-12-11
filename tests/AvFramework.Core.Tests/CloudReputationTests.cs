using Xunit;
using System.Net;
using System.Text;
using AvFramework.Core.Cloud;
using AvFramework.Core.Models;

namespace AvFramework.Core.Tests;

/// <summary>
/// 云查杀测试。全部使用桩服务商 / 桩 HTTP 处理器，不产生任何真实网络请求。
/// </summary>
public sealed class CloudReputationTests
{
    private const string HashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string HashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string HashC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    [Fact]
    public async Task ConsensusMalicious_WhenEnoughEnginesAgree()
    {
        var service = CreateService(new FakeProvider(_ => Malicious(12, 70, "Trojan.Emotet")));

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Malicious, result.Status);
        Assert.True(result.IsMalicious);
        Assert.Equal(12, result.Positives);
        Assert.Equal(70, result.TotalEngines);
        Assert.Equal("Trojan.Emotet", result.ThreatName);
        Assert.True(result.AllowsAutoQuarantine);
    }

    [Fact]
    public async Task SingleEngineVerdict_IsSuspiciousOnly()
    {
        var service = CreateService(new FakeProvider(_ => Malicious(1, 70, null)));

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Suspicious, result.Status);
        Assert.False(result.AllowsAutoQuarantine);
    }

    [Fact]
    public async Task MaliciousButFewPositives_DoesNotAllowAutoQuarantine()
    {
        var options = Options();
        options.QuarantineMinPositives = 5;
        var service = CreateService(new FakeProvider(_ => Malicious(4, 70, null)), options);

        var result = await service.CheckAsync(HashA);

        // 4 >= MinPositives(3) 判黑，但低于自动处置阈值 5。
        Assert.Equal(CloudVerdictStatus.Malicious, result.Status);
        Assert.False(result.AllowsAutoQuarantine);
    }

    [Fact]
    public async Task SmallEngineSample_IsNotTreatedAsMalicious()
    {
        // 只有 2 个引擎参与且都判黑：样本太新，不做重判。
        var service = CreateService(new FakeProvider(_ => Malicious(2, 2, null)));

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Suspicious, result.Status);
    }

    [Fact]
    public async Task KnownButClean_IsClean()
    {
        var service = CreateService(new FakeProvider(_ => new ProviderVerdict
        {
            Provider = "Fake",
            Found = true,
            Positives = 0,
            TotalEngines = 70
        }));

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Clean, result.Status);
        Assert.False(result.IsMalicious);
    }

    [Fact]
    public async Task UnknownSample_IsUnknown_NotClean()
    {
        var service = CreateService(new FakeProvider(_ => new ProviderVerdict { Provider = "Fake", Found = false }));

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Unknown, result.Status);
        Assert.False(result.IsMalicious);
    }

    [Fact]
    public async Task Cache_PreventsSecondQuery()
    {
        var provider = new FakeProvider(_ => Malicious(10, 70, "X"));
        var service = CreateService(provider);

        var first = await service.CheckAsync(HashA);
        var second = await service.CheckAsync(HashA);

        Assert.False(first.FromCache);
        Assert.True(second.FromCache);
        Assert.Equal(1, provider.Calls);
        Assert.Equal(10, second.Positives);
    }

    [Fact]
    public async Task Cache_ExpiresAfterTtl()
    {
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var options = Options();
        options.CacheTtlHours = 1;
        var provider = new FakeProvider(_ => Malicious(10, 70, "X"));
        var service = CreateService(new[] { provider }, options, () => now);

        await service.CheckAsync(HashA);
        now = now.AddHours(2);
        var result = await service.CheckAsync(HashA);

        Assert.False(result.FromCache);
        Assert.Equal(2, provider.Calls);
    }

    [Fact]
    public async Task RateLimit_BlocksExtraLookups()
    {
        var options = Options();
        options.MaxLookupsPerMinute = 2;
        var service = CreateService(new FakeProvider(_ => Malicious(10, 70, "X")), options);

        await service.CheckAsync(HashA);
        await service.CheckAsync(HashB);
        var third = await service.CheckAsync(HashC);

        Assert.Equal(CloudVerdictStatus.Unavailable, third.Status);
        Assert.Contains("限流", third.Message);
    }

    [Fact]
    public async Task AllProvidersFail_IsUnavailable_NotClean()
    {
        var service = CreateService(
            new FakeProvider(_ => new ProviderVerdict { Provider = "A", Error = "网络错误" }),
            new FakeProvider(_ => new ProviderVerdict { Provider = "B", Error = "无权限" }));

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Unavailable, result.Status);
        Assert.Contains("云端服务全部不可用", result.Message);
    }

    [Fact]
    public async Task InvalidHash_IsRejectedWithoutQuerying()
    {
        var provider = new FakeProvider(_ => Malicious(10, 70, "X"));
        var service = CreateService(provider);

        var result = await service.CheckAsync("not-a-hash");

        Assert.Equal(CloudVerdictStatus.Unavailable, result.Status);
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task DisabledCloud_IsUnavailable()
    {
        var options = Options();
        options.Enabled = false;
        var service = CreateService(new FakeProvider(_ => Malicious(10, 70, "X")), options);

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Unavailable, result.Status);
        Assert.Contains("未启用", result.Message);
    }

    [Fact]
    public async Task NoProviders_IsUnavailable()
    {
        var service = CreateService();

        var result = await service.CheckAsync(HashA);

        Assert.Equal(CloudVerdictStatus.Unavailable, result.Status);
        Assert.Contains("未配置", result.Message);
    }

    [Fact]
    public async Task VirusTotal_ParsesStatsAndSendsApiKey()
    {
        const string json = """
        {
          "data": {
            "attributes": {
              "last_analysis_stats": {
                "malicious": 10, "suspicious": 2, "harmless": 50, "undetected": 8, "timeout": 3
              },
              "popular_threat_classification": { "suggested_threat_label": "trojan.emotet/win32" }
            }
          }
        }
        """;

        var handler = new StubHttpHandler(_ => Json(json));
        var provider = new VirusTotalProvider(new HttpClient(handler), "test-key");

        var verdict = await provider.QueryAsync(HashA);

        Assert.True(verdict.Found);
        Assert.Equal(12, verdict.Positives);
        Assert.Equal(70, verdict.TotalEngines); // timeout 不计入分母
        Assert.Equal("trojan.emotet/win32", verdict.ThreatName);
        Assert.Contains("/api/v3/files/" + HashA, handler.Requests[0].RequestUri!.ToString());
        Assert.Equal("test-key", handler.Requests[0].Headers.GetValues("x-apikey").Single());
    }

    [Fact]
    public async Task VirusTotal_404_MeansNotFound()
    {
        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var provider = new VirusTotalProvider(new HttpClient(handler), "test-key");

        var verdict = await provider.QueryAsync(HashA);

        Assert.False(verdict.Found);
        Assert.False(verdict.IsError);
    }

    [Fact]
    public async Task VirusTotal_Unauthorized_IsError()
    {
        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));
        var provider = new VirusTotalProvider(new HttpClient(handler), "bad-key");

        var verdict = await provider.QueryAsync(HashA);

        Assert.True(verdict.IsError);
        Assert.Contains("Key", verdict.Error);
    }

    [Fact]
    public async Task VirusTotal_MissingKey_IsErrorWithoutRequest()
    {
        var handler = new StubHttpHandler(_ => Json("{}"));
        var provider = new VirusTotalProvider(new HttpClient(handler), "");

        var verdict = await provider.QueryAsync(HashA);

        Assert.True(verdict.IsError);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task MalwareBazaar_HashNotFound_MeansNotFound()
    {
        var handler = new StubHttpHandler(_ => Json("{\"query_status\":\"hash_not_found\"}"));
        var provider = new MalwareBazaarProvider(new HttpClient(handler), "auth-key");

        var verdict = await provider.QueryAsync(HashA);

        Assert.False(verdict.Found);
        Assert.False(verdict.IsError);
    }

    [Fact]
    public async Task MalwareBazaar_Hit_IsReportedAsKnownSample()
    {
        var handler = new StubHttpHandler(_ => Json(
            "{\"query_status\":\"ok\",\"data\":[{\"signature\":\"AgentTesla\",\"tags\":[\"exe\"]}]}"));
        var provider = new MalwareBazaarProvider(new HttpClient(handler), "auth-key");

        var verdict = await provider.QueryAsync(HashA);

        Assert.True(verdict.Found);
        Assert.Equal(1, verdict.Positives);
        Assert.Equal("AgentTesla", verdict.ThreatName);
        Assert.Equal("auth-key", handler.Requests[0].Headers.GetValues("Auth-Key").Single());
    }

    [Fact]
    public async Task MalwareBazaar_Unauthorized_IsError()
    {
        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));
        var provider = new MalwareBazaarProvider(new HttpClient(handler), "bad");

        var verdict = await provider.QueryAsync(HashA);

        Assert.True(verdict.IsError);
    }

    [Fact]
    public async Task FileAnalyzer_ReportsCloudDetection()
    {
        using var workspace = new TempWorkspace();
        var sample = workspace.GetPath("sample.exe");
        File.WriteAllBytes(sample, Encoding.ASCII.GetBytes("MZ fake payload"));
        var service = CreateService(new FakeProvider(_ => Malicious(12, 70, "Trojan.X")));
        var analyzer = new CloudFileAnalyzer(service);

        var detection = await analyzer.AnalyzeAsync(sample);

        Assert.NotNull(detection);
        Assert.Equal("Cloud", detection!.Engine);
        Assert.Equal("CLOUD.Consensus", detection.RuleId);
        Assert.Contains("Trojan.X", detection.RuleName);
        Assert.True(detection.AutoQuarantineAllowed);
        Assert.True(detection.RiskScore > 0);
    }

    [Fact]
    public async Task FileAnalyzer_SkipsUnlistedExtensions()
    {
        using var workspace = new TempWorkspace();
        var sample = workspace.GetPath("document.txt");
        File.WriteAllText(sample, "hello");
        var provider = new FakeProvider(_ => Malicious(12, 70, "Trojan.X"));
        var service = CreateService(provider);
        var analyzer = new CloudFileAnalyzer(service);

        var detection = await analyzer.AnalyzeAsync(sample);

        Assert.Null(detection);
        // 连哈希都不应该被计算（更不应该被外发）。
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task FileAnalyzer_DoesNothingWhenDisabled()
    {
        using var workspace = new TempWorkspace();
        var sample = workspace.GetPath("sample.exe");
        File.WriteAllBytes(sample, Encoding.ASCII.GetBytes("MZ"));
        var options = Options();
        options.Enabled = false;
        var service = CreateService(new FakeProvider(_ => Malicious(12, 70, "X")), options);
        var analyzer = new CloudFileAnalyzer(service);

        Assert.Null(await analyzer.AnalyzeAsync(sample));
    }

    [Fact]
    public async Task SuspiciousIsNotReported_UnlessExplicitlyEnabled()
    {
        using var workspace = new TempWorkspace();
        var sample = workspace.GetPath("sample.exe");
        File.WriteAllBytes(sample, Encoding.ASCII.GetBytes("MZ"));

        var quiet = Options(); // ReportSuspicious = false
        var quietAnalyzer = new CloudFileAnalyzer(
            CreateService(new FakeProvider(_ => Malicious(1, 70, null)), quiet));
        Assert.Null(await quietAnalyzer.AnalyzeAsync(sample));

        var loud = Options();
        loud.ReportSuspicious = true;
        var loudAnalyzer = new CloudFileAnalyzer(
            CreateService(new FakeProvider(_ => Malicious(1, 70, null)), loud));
        var detection = await loudAnalyzer.AnalyzeAsync(sample);
        Assert.NotNull(detection);
        Assert.Equal(ThreatSeverity.Low, detection!.Severity);
        Assert.False(detection.AutoQuarantineAllowed);
    }

    // ---------------- 辅助 ----------------

    private static CloudConsensusOptions Options() => new()
    {
        Enabled = true,
        MinPositives = 3,
        MinTotalEngines = 8,
        QuarantineMinPositives = 5,
        MaxLookupsPerMinute = 60
    };

    private static ProviderVerdict Malicious(int positives, int total, string? name) => new()
    {
        Provider = "Fake",
        Found = true,
        Positives = positives,
        TotalEngines = total,
        ThreatName = name
    };

    private static CloudReputationService CreateService(params ICloudReputationProvider[] providers) =>
        CreateService((IEnumerable<ICloudReputationProvider>)providers, Options(), null);

    private static CloudReputationService CreateService(
        ICloudReputationProvider provider,
        CloudConsensusOptions options) =>
        CreateService(new[] { provider }, options, null);

    private static CloudReputationService CreateService(
        IEnumerable<ICloudReputationProvider> providers,
        CloudConsensusOptions? options = null,
        Func<DateTimeOffset>? clock = null)
    {
        var cachePath = Path.Combine(
            Path.GetTempPath(), "avfw-cloud-test-" + Guid.NewGuid().ToString("N") + ".json");
        var cache = new CloudCacheStore(cachePath);
        return new CloudReputationService(providers, cache, options ?? Options(), clock: clock);
    }

    private static HttpResponseMessage Json(string json) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json")
    };

    private sealed class FakeProvider : ICloudReputationProvider
    {
        private readonly Func<string, ProviderVerdict> _factory;
        private int _calls;

        public FakeProvider(Func<string, ProviderVerdict> factory) => _factory = factory;

        public string Name => "Fake";

        public int Calls => _calls;

        public Task<ProviderVerdict> QueryAsync(string sha256, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(_factory(sha256));
        }
    }

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) =>
            _responder = responder;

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
