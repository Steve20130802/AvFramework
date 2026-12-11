using System.Security.Cryptography;
using AvFramework.Core.Logging;
using AvFramework.Core.Models;

namespace AvFramework.Core.Cloud;

/// <summary>
/// 云查杀服务：把多个云端信誉源聚合成一个结论。
///
/// 关键设计：
/// 1. **只发哈希**。文件内容、文件名、路径都不离开本机；这是隐私底线。
/// 2. **共识判定**。单个引擎判黑不算（误报/引擎差异很常见），
///    需要"至少 N 个引擎判黑且参与引擎数足够"才升级为恶意。
/// 3. **本地限流 + 缓存**。保护第三方 API 配额，命中缓存时不发请求。
/// 4. **失败不阻断**。断网/无 Key/限流都只是 <see cref="CloudVerdictStatus.Unavailable"/>，
///    本地特征库与启发式照常工作。
/// </summary>
public sealed class CloudReputationService : IDisposable
{
    /// <summary>
    /// 服务商列表可运行时替换（用户在界面填好 API Key 后无需重启程序）。
    /// 读取方总是先取本地快照，替换是原子赋值。
    /// </summary>
    private volatile IReadOnlyList<ICloudReputationProvider> _providers;

    private readonly CloudCacheStore _cache;
    private readonly CloudConsensusOptions _options;
    private readonly IAppLogger? _logger;
    private readonly Func<DateTimeOffset> _clock;

    /// <summary>最近一分钟内的查询时间戳（本地限流用）。</summary>
    private readonly Queue<DateTimeOffset> _recentLookups = new();
    private readonly object _gate = new();

    public CloudReputationService(
        IEnumerable<ICloudReputationProvider> providers,
        CloudCacheStore cache,
        CloudConsensusOptions options,
        IAppLogger? logger = null,
        Func<DateTimeOffset>? clock = null)
    {
        _providers = providers?.ToList() ?? new List<ICloudReputationProvider>();
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _options = options ?? new CloudConsensusOptions();
        _logger = logger;
        _clock = clock ?? (() => DateTimeOffset.Now);
    }

    public CloudConsensusOptions Options => _options;

    public IReadOnlyList<ICloudReputationProvider> Providers => _providers;

    /// <summary>运行时替换服务商（例如用户刚填好 API Key），无需重启程序。</summary>
    public void UpdateProviders(IEnumerable<ICloudReputationProvider> providers) =>
        _providers = (providers ?? Enumerable.Empty<ICloudReputationProvider>()).ToList();

    public CloudCacheStore Cache => _cache;

    /// <summary>按 SHA-256 查证。永不抛异常（失败以 Unavailable 返回）。</summary>
    public async Task<CloudReputationResult> CheckAsync(string sha256, CancellationToken cancellationToken = default)
    {
        var hash = (sha256 ?? "").Trim().ToLowerInvariant();
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit))
        {
            return CloudReputationResult.Unavailable(hash, "SHA-256 格式不正确");
        }

        var now = _clock();

        if (_cache.TryGet(hash, now, out var cached))
        {
            return FromCache(cached);
        }

        if (!_options.Enabled)
        {
            return CloudReputationResult.Unavailable(hash, "云查杀未启用");
        }

        var providers = _providers;
        if (providers.Count == 0)
        {
            return CloudReputationResult.Unavailable(hash, "未配置任何云端服务商");
        }

        if (!TryAcquireRateLimit(now))
        {
            return CloudReputationResult.Unavailable(hash,
                $"本地限流：每分钟最多查询 {_options.MaxLookupsPerMinute} 次");
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.TimeoutSeconds));

        var verdicts = await Task.WhenAll(providers.Select(p => QuerySafeAsync(p, hash, timeout.Token)))
            .ConfigureAwait(false);

        var errors = verdicts.Where(v => v.IsError).ToList();
        if (verdicts.All(v => v.IsError))
        {
            var detail = string.Join("；", errors.Select(e => $"{e.Provider}: {e.Error}"));
            _logger?.Log(LogCategory.Cloud, "WARN", $"云查证失败 {hash}：{detail}");
            return CloudReputationResult.Unavailable(hash, "云端服务全部不可用：" + detail);
        }

        var found = verdicts.Where(v => !v.IsError && v.Found).ToList();
        var result = Aggregate(hash, found, verdicts, errors.Count);

        // 未命中的 Unknown 也缓存，但只缓 6 小时；Unavailable 不缓存（可能只是临时故障）。
        if (result.Status != CloudVerdictStatus.Unavailable)
        {
            _cache.Set(new CloudCacheEntry
            {
                Sha256 = hash,
                Status = result.Status,
                Positives = result.Positives,
                TotalEngines = result.TotalEngines,
                ThreatName = result.ThreatName,
                CheckedAt = now,
                TtlHours = result.Status == CloudVerdictStatus.Unknown ? 6 : _options.CacheTtlHours,
                Sources = result.Sources.ToList()
            });
        }

        if (result.IsMalicious)
        {
            _logger?.Log(LogCategory.Cloud, "WARN",
                $"云端判黑 {hash}：{result.RatioText} 引擎判黑，标签 {result.ThreatName ?? "未知"}");
        }

        return result;
    }

    /// <summary>对文件计算 SHA-256 后查证（流式，内存占用恒定）。</summary>
    public async Task<CloudReputationResult> CheckFileAsync(string filePath, CancellationToken cancellationToken = default)
    {
        string hash;
        try
        {
            hash = await Task.Run(() => ComputeSha256(filePath, cancellationToken), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return CloudReputationResult.Unavailable("", "计算文件哈希失败：" + ex.Message);
        }

        return await CheckAsync(hash, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>流式计算 SHA-256（64KB 缓冲，内存占用与文件大小无关）。</summary>
    public static string ComputeSha256(string filePath, CancellationToken cancellationToken = default)
    {
        using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            64 * 1024,
            FileOptions.SequentialScan);

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            hasher.AppendData(buffer, 0, read);
        }

        return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
    }

    private CloudReputationResult Aggregate(
        string hash,
        List<ProviderVerdict> found,
        ProviderVerdict[] verdicts,
        int errorCount)
    {
        var sources = found.Select(v => v.Provider).ToList();
        if (found.Count == 0)
        {
            var note = errorCount > 0
                ? $"（{errorCount} 个服务商查询失败）"
                : "";
            return new CloudReputationResult
            {
                Sha256 = hash,
                Status = CloudVerdictStatus.Unknown,
                Sources = verdicts.Where(v => !v.IsError).Select(v => v.Provider).ToList(),
                Message = "云端无该样本记录" + note
            };
        }

        var positives = found.Max(v => v.Positives);
        var total = found.Max(v => v.TotalEngines);
        var threatName = found
            .OrderByDescending(v => v.Positives)
            .Select(v => v.ThreatName)
            .FirstOrDefault(n => !string.IsNullOrWhiteSpace(n));

        CloudVerdictStatus status;
        if (positives >= _options.MinPositives && total >= _options.MinTotalEngines)
        {
            status = CloudVerdictStatus.Malicious;
        }
        else if (positives > 0)
        {
            status = CloudVerdictStatus.Suspicious;
        }
        else
        {
            status = CloudVerdictStatus.Clean;
        }

        var allowsQuarantine =
            status == CloudVerdictStatus.Malicious &&
            _options.AllowAutoQuarantine &&
            positives >= _options.QuarantineMinPositives;

        var message = status switch
        {
            CloudVerdictStatus.Malicious => $"云端共识判黑：{positives}/{total} 引擎判黑" +
                                            (threatName is null ? "" : $"，标签 {threatName}"),
            CloudVerdictStatus.Suspicious => $"少量引擎判黑：{positives}/{total}，未达处置阈值",
            CloudVerdictStatus.Clean => $"云端有记录且无引擎判黑（{total} 个引擎参与）",
            _ => "云端无该样本记录"
        };

        if (errorCount > 0)
        {
            message += $"（{errorCount} 个服务商查询失败）";
        }

        return new CloudReputationResult
        {
            Sha256 = hash,
            Status = status,
            Positives = positives,
            TotalEngines = total,
            ThreatName = threatName,
            Sources = sources,
            AllowsAutoQuarantine = allowsQuarantine,
            Message = message
        };
    }

    private CloudReputationResult FromCache(CloudCacheEntry entry) => new()
    {
        Sha256 = entry.Sha256,
        Status = entry.Status,
        Positives = entry.Positives,
        TotalEngines = entry.TotalEngines,
        ThreatName = entry.ThreatName,
        Sources = entry.Sources,
        CheckedAt = entry.CheckedAt,
        FromCache = true,
        AllowsAutoQuarantine =
            entry.Status == CloudVerdictStatus.Malicious &&
            _options.AllowAutoQuarantine &&
            entry.Positives >= _options.QuarantineMinPositives,
        Message = $"{entry.Status}（缓存于 {entry.CheckedAt:yyyy-MM-dd HH:mm}）"
    };

    private async Task<ProviderVerdict> QuerySafeAsync(
        ICloudReputationProvider provider,
        string sha256,
        CancellationToken cancellationToken)
    {
        try
        {
            var verdict = await provider.QueryAsync(sha256, cancellationToken).ConfigureAwait(false);
            return verdict ?? new ProviderVerdict { Provider = provider.Name, Error = "服务商返回空结果" };
        }
        catch (OperationCanceledException)
        {
            return new ProviderVerdict { Provider = provider.Name, Error = "查询超时" };
        }
        catch (Exception ex)
        {
            var message = ex.Message.Length > 120 ? ex.Message[..120] : ex.Message;
            return new ProviderVerdict { Provider = provider.Name, Error = message };
        }
    }

    private bool TryAcquireRateLimit(DateTimeOffset now)
    {
        lock (_gate)
        {
            var cutoff = now.AddMinutes(-1);
            while (_recentLookups.Count > 0 && _recentLookups.Peek() < cutoff)
            {
                _recentLookups.Dequeue();
            }

            if (_recentLookups.Count >= _options.MaxLookupsPerMinute)
            {
                return false;
            }

            _recentLookups.Enqueue(now);
            return true;
        }
    }

    public void Dispose() => _cache.Flush();
}
