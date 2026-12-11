namespace AvFramework.Core.Cloud;

/// <summary>云端查证结论。</summary>
public enum CloudVerdictStatus
{
    /// <summary>云端没有该样本的记录（≠ 安全，只是"不认识"）。</summary>
    Unknown,

    /// <summary>云端有记录且没有引擎判黑。</summary>
    Clean,

    /// <summary>有少量引擎判黑，但未达到处置阈值。</summary>
    Suspicious,

    /// <summary>多引擎共识判黑。</summary>
    Malicious,

    /// <summary>本次查证没有拿到有效结果（未启用、限流、断网、无 Key 等）。</summary>
    Unavailable
}

/// <summary>云查杀参数。</summary>
public sealed class CloudConsensusOptions
{
    /// <summary>
    /// 是否启用云查杀。
    ///
    /// **默认关闭**：云查杀会把文件哈希发送到外部服务，属于用户必须显式同意的行为，
    /// 而且需要用户自备 API Key（本项目不内置、也不会替用户申请）。
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>判定为恶意所需的最少判黑引擎数。</summary>
    public int MinPositives { get; set; } = 3;

    /// <summary>判定为恶意所需的最少参与引擎数（样本太新、引擎太少时不做重判）。</summary>
    public int MinTotalEngines { get; set; } = 8;

    /// <summary>允许自动隔离所需的最少判黑引擎数（比判定阈值更严格）。</summary>
    public int QuarantineMinPositives { get; set; } = 5;

    /// <summary>是否把"少量引擎判黑"也上报为低危告警。默认关闭，保持安静。</summary>
    public bool ReportSuspicious { get; set; }

    /// <summary>本地限流：每分钟最多查询多少个哈希。保护第三方 API 配额。</summary>
    public int MaxLookupsPerMinute { get; set; } = 20;

    /// <summary>单次查证的整体超时（秒）。</summary>
    public int TimeoutSeconds { get; set; } = 8;

    /// <summary>缓存有效期（小时）。命中的结论在有效期内不再重复请求。</summary>
    public int CacheTtlHours { get; set; } = 24 * 7;

    /// <summary>缓存条目上限，超过后按时间淘汰最旧条目（控制内存与磁盘占用）。</summary>
    public int MaxCacheEntries { get; set; } = 20_000;

    /// <summary>允许自动隔离。</summary>
    public bool AllowAutoQuarantine { get; set; } = true;

    /// <summary>参与云端查证的扩展名（避免把用户文档哈希发出去）。</summary>
    public List<string> QueryExtensions { get; set; } = new()
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".msp", ".msix",
        ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd",
        ".jar", ".apk", ".docm", ".xlsm", ".pptm"
    };

    /// <summary>超过该大小的文件不查证（避免大文件哈希耗时与隐私顾虑）。</summary>
    public long MaxFileSize { get; set; } = 128L * 1024 * 1024;

    /// <summary>该文件是否应该送去云端查证（扩展名 + 大小门控）。</summary>
    public bool ShouldQuery(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        var extension = Path.GetExtension(filePath);
        if (!QueryExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            var length = new FileInfo(filePath).Length;
            return length > 0 && length <= MaxFileSize;
        }
        catch
        {
            return false;
        }
    }

    public CloudConsensusOptions Clone() => new()
    {
        Enabled = Enabled,
        MinPositives = MinPositives,
        MinTotalEngines = MinTotalEngines,
        QuarantineMinPositives = QuarantineMinPositives,
        ReportSuspicious = ReportSuspicious,
        MaxLookupsPerMinute = MaxLookupsPerMinute,
        TimeoutSeconds = TimeoutSeconds,
        CacheTtlHours = CacheTtlHours,
        MaxCacheEntries = MaxCacheEntries,
        AllowAutoQuarantine = AllowAutoQuarantine,
        QueryExtensions = new List<string>(QueryExtensions),
        MaxFileSize = MaxFileSize
    };

    public void Normalize()
    {
        MinPositives = Math.Clamp(MinPositives, 1, 60);
        MinTotalEngines = Math.Clamp(MinTotalEngines, 1, 100);
        QuarantineMinPositives = Math.Clamp(QuarantineMinPositives, MinPositives, 100);
        MaxLookupsPerMinute = Math.Clamp(MaxLookupsPerMinute, 1, 600);
        TimeoutSeconds = Math.Clamp(TimeoutSeconds, 1, 120);
        CacheTtlHours = Math.Clamp(CacheTtlHours, 1, 24 * 30);
        MaxCacheEntries = Math.Clamp(MaxCacheEntries, 100, 200_000);
        MaxFileSize = Math.Clamp(MaxFileSize, 1024, 2L * 1024 * 1024 * 1024);
        QueryExtensions = (QueryExtensions ?? new List<string>())
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .Select(e => e.StartsWith('.') ? e : "." + e)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}

/// <summary>一个云端服务商对某个哈希的单次答复。</summary>
public sealed class ProviderVerdict
{
    public string Provider { get; init; } = "";

    /// <summary>云端是否存在该样本的记录。</summary>
    public bool Found { get; init; }

    public int Positives { get; init; }
    public int TotalEngines { get; init; }
    public string? ThreatName { get; init; }

    /// <summary>查询失败原因（网络/限流/无权限）。非空时 <see cref="Found"/> 无意义。</summary>
    public string? Error { get; init; }

    public bool IsError => !string.IsNullOrEmpty(Error);
}

/// <summary>云查证结论。</summary>
public sealed class CloudReputationResult
{
    public string Sha256 { get; init; } = "";
    public CloudVerdictStatus Status { get; init; } = CloudVerdictStatus.Unknown;
    public int Positives { get; init; }
    public int TotalEngines { get; init; }
    public string? ThreatName { get; init; }
    public IReadOnlyList<string> Sources { get; init; } = Array.Empty<string>();
    public DateTimeOffset CheckedAt { get; init; } = DateTimeOffset.Now;
    public bool FromCache { get; init; }
    public bool AllowsAutoQuarantine { get; init; }
    public string Message { get; init; } = "";

    public bool IsMalicious => Status == CloudVerdictStatus.Malicious;

    /// <summary>判黑引擎占比（0-1），用于给出风险分。</summary>
    public double Ratio => TotalEngines <= 0 ? 0 : Positives / (double)TotalEngines;

    public string RatioText => TotalEngines <= 0 ? "无数据" : $"{Positives}/{TotalEngines}";

    public static CloudReputationResult Unavailable(string sha256, string message) => new()
    {
        Sha256 = sha256,
        Status = CloudVerdictStatus.Unavailable,
        Message = message
    };
}

/// <summary>
/// 云端信誉服务商扩展点。实现该接口即可接入新的云端引擎
/// （VirusTotal、MalwareBazaar，或自建/私有云）。
/// </summary>
public interface ICloudReputationProvider
{
    string Name { get; }

    /// <summary>按 SHA-256 查询。实现方不应抛异常中的敏感信息；异常由服务层兜底。</summary>
    Task<ProviderVerdict> QueryAsync(string sha256, CancellationToken cancellationToken);
}
