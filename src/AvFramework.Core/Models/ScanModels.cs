namespace AvFramework.Core.Models;

/// <summary>一次扫描请求。</summary>
public sealed class ScanRequest
{
    public ScanTargetKind Kind { get; set; } = ScanTargetKind.Directory;

    /// <summary>文件或目录路径；全盘扫描时为空，由引擎枚举固定磁盘。</summary>
    public List<string> Paths { get; set; } = new();

    /// <summary>扫描线程数。</summary>
    public int ThreadCount { get; set; } = Math.Max(1, Environment.ProcessorCount / 2);

    /// <summary>超过此大小的文件只跳过、不做内容匹配（MB 级大文件由调用方决定策略）。</summary>
    public long MaxFileSizeBytes { get; set; } = 64L * 1024 * 1024;

    /// <summary>仅扫描指定扩展名（如 .exe、.dll），为空表示全部。</summary>
    public List<string>? IncludeExtensions { get; set; }
}

/// <summary>一条威胁检测结果。</summary>
public sealed class Detection
{
    public string FilePath { get; set; } = "";
    public string RuleId { get; set; } = "";
    public string RuleName { get; set; } = "";
    public string Description { get; set; } = "";
    public ThreatSeverity Severity { get; set; }
    public string MatchDetail { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long FileSize { get; set; }
    public DateTimeOffset DetectedAt { get; set; } = DateTimeOffset.Now;

    /// <summary>
    /// 产出这条结论的引擎名称：<c>Signature</c> / <c>Heuristic</c> / <c>Cloud</c>。
    /// 不同引擎的可信度不同，自动隔离策略据此分级（见 <see cref="AutoQuarantineAllowed"/>）。
    /// </summary>
    public string Engine { get; set; } = "";

    /// <summary>
    /// 风险评分（0-100），目前只有启发式引擎会给出。签名命中为 null（100% 确定）。
    /// </summary>
    public int? RiskScore { get; set; }

    /// <summary>
    /// 该结论是否允许被实时防护**自动隔离**。
    ///
    /// 分级设计：确定性的签名命中与高置信度云端共识允许自动隔离；
    /// 启发式评分默认只告警不隔离——统计型判断不适合直接处置用户文件。
    /// </summary>
    public bool AutoQuarantineAllowed { get; set; } = true;

    public string FileName => System.IO.Path.GetFileName(FilePath);
    public string SeverityText => Severity.ToString();
    public string DetectedAtText => DetectedAt.ToString("yyyy-MM-dd HH:mm:ss");

    public string SizeText => FileSize switch
    {
        < 1024 => $"{FileSize} B",
        < 1024 * 1024 => $"{FileSize / 1024.0:F1} KB",
        _ => $"{FileSize / 1024.0 / 1024.0:F2} MB"
    };
}

/// <summary>扫描进度快照，由扫描引擎在后台线程发出。</summary>
public sealed class ScanProgress
{
    public int FilesScanned { get; init; }
    public int FilesTotal { get; init; }
    public int ThreatsFound { get; init; }
    public string CurrentFile { get; init; } = "";
    public TimeSpan Elapsed { get; init; }

    public double Percent => FilesTotal <= 0 ? 0 : Math.Min(100.0, FilesScanned * 100.0 / FilesTotal);
}

/// <summary>
/// 枚举失败的一条记录（如无权限的目录、不可读的目标）。
/// 扫描引擎不再静默跳过：每条失败都会写日志并保留在结果里，
/// 避免“扫描完成”掩盖被跳过的区域。
/// </summary>
public sealed class ScanError
{
    public string Path { get; init; } = "";
    public string Kind { get; init; } = "";
    public string Message { get; init; } = "";

    public string Display => $"[{Kind}] {Path}：{Message}";
}

/// <summary>一次扫描的最终结果。</summary>
public sealed class ScanResult
{
    public ScanRequest Request { get; set; } = new();
    public List<Detection> Detections { get; set; } = new();
    public int FilesScanned { get; set; }
    public int FilesSkipped { get; set; }
    public int Errors { get; set; }

    /// <summary>命中特征但在白名单中被放行的文件数。</summary>
    public int FilesWhitelisted { get; set; }

    /// <summary>枚举阶段失败的路径明细（无权限、不存在、I/O 错误等）。</summary>
    public List<ScanError> ErrorDetails { get; set; } = new();

    public bool Canceled { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset FinishedAt { get; set; }

    public TimeSpan Duration => FinishedAt - StartedAt;

    /// <summary>扫描是否完整覆盖了目标（有失败路径时为 false，界面应提示“扫描范围不完整”）。</summary>
    public bool IsComplete => !Canceled && Errors == 0;
}
