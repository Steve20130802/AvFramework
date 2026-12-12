using AvFramework.Core.Cloud;
using AvFramework.Core.Heuristics;
using AvFramework.Core.Models;
using AvFramework.Core.Signatures;

namespace AvFramework.Core.Analysis;

/// <summary>单文件深度分析报告（CLI --analyze / 右键菜单 / 教学演示共用）。</summary>
public sealed class FileAnalysisReport
{
    public string FilePath { get; init; } = "";
    public long FileSize { get; init; }
    public string Sha256 { get; init; } = "";
    public string DetectedType { get; init; } = "";
    public bool ExtensionMismatch { get; init; }
    public bool Whitelisted { get; init; }

    /// <summary>命中特征库的规则（可能为空）。</summary>
    public IReadOnlyList<Detection> SignatureMatches { get; init; } = Array.Empty<Detection>();

    /// <summary>启发式评分。</summary>
    public HeuristicVerdict? Heuristics { get; init; }

    /// <summary>云端结论（未启用时为 null）。</summary>
    public CloudReputationResult? Cloud { get; init; }

    /// <summary>读取/分析失败的原因（例如被系统杀软拦截读取）。为空表示正常完成。</summary>
    public string? ReadError { get; init; }

    /// <summary>综合结论：命中 / 可疑 / 未发现威胁 / 无法读取。</summary>
    public string Verdict
    {
        get
        {
            if (!string.IsNullOrEmpty(ReadError))
            {
                return "无法读取（可能被系统杀软拦截）";
            }

            if (SignatureMatches.Count > 0)
            {
                return $"命中特征库（{SignatureMatches[0].RuleName}）";
            }

            if (Heuristics is { IsSuspicious: true })
            {
                return $"启发式可疑（{Heuristics.Score}/100）";
            }

            return "未发现威胁特征";
        }
    }

    /// <summary>命令行 / 界面使用的完整文本报告。</summary>
    public string ToText()
    {
        var lines = new List<string>
        {
            "== 文件深度分析 ==",
            $"路径：{FilePath}",
            $"大小：{FormatSize(FileSize)}",
            $"SHA-256：{Sha256}",
            $"识别类型：{DetectedType}",
            $"白名单：{(Whitelisted ? "是（已放行）" : "否")}"
        };

        lines.Add($"综合结论：{Verdict}");

        if (!string.IsNullOrEmpty(ReadError))
        {
            lines.Add("读取失败原因：" + ReadError);
            lines.Add("提示：Windows Defender 等系统杀软可能阻止读取含恶意特征的文件，" +
                      "这种情况下无法给出内容级结论。");
        }

        if (SignatureMatches.Count > 0)
        {
            lines.Add(string.Empty);
            lines.Add("特征库命中：");
            foreach (var match in SignatureMatches)
            {
                lines.Add($"  [{match.Engine}] {match.RuleName}（{match.RuleId}，{match.SeverityText}）");
                if (!string.IsNullOrWhiteSpace(match.Description))
                {
                    lines.Add($"    {match.Description}");
                }
            }
        }

        if (Heuristics is { } heuristic)
        {
            lines.Add(string.Empty);
            lines.Add($"启发式评分：{heuristic.Score}/100（阈值 {heuristic.Threshold}，{(heuristic.IsSuspicious ? "超过阈值" : "未超过阈值")}）");
            foreach (var indicator in heuristic.Indicators)
            {
                lines.Add($"  +{indicator.Weight,2}  {indicator.Description}" +
                          (string.IsNullOrEmpty(indicator.Evidence) ? "" : $"（{indicator.Evidence}）"));
            }

            if (heuristic.Indicators.Count == 0)
            {
                lines.Add("  未发现可疑结构");
            }
        }

        if (Cloud is { } cloud)
        {
            lines.Add(string.Empty);
            lines.Add($"云端查证：{cloud.Status}（{cloud.Message}）" +
                      (cloud.TotalEngines > 0 ? $"，引擎 {cloud.RatioText}" : ""));
        }

        return string.Join(Environment.NewLine, lines);
    }

    public static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:F1} KB",
        < 1024L * 1024 * 1024 => $"{bytes / 1024.0 / 1024.0:F2} MB",
        _ => $"{bytes / 1024.0 / 1024.0 / 1024.0:F2} GB"
    };
}

/// <summary>
/// 单文件深度分析服务：把"类型识别 + 特征库 + 启发式 + 云端"的结果汇总成一份报告。
/// 这是本项目最想提供的能力——不是只告诉你"有毒没毒"，而是告诉你**为什么**。
/// </summary>
public sealed class FileAnalysisService
{
    private readonly ISignatureStore _signatures;
    private readonly HeuristicOptions _heuristicOptions;
    private readonly CloudReputationService? _cloud;

    /// <summary>是否把文件送去云端查证（默认不——右键检查时不应自动外发哈希）。</summary>
    public bool IncludeCloud { get; set; }

    public FileAnalysisService(
        ISignatureStore signatures,
        HeuristicOptions heuristicOptions,
        CloudReputationService? cloud = null)
    {
        _signatures = signatures ?? throw new ArgumentNullException(nameof(signatures));
        _heuristicOptions = heuristicOptions ?? new HeuristicOptions();
        _cloud = cloud;
    }

    public async Task<FileAnalysisReport> AnalyzeAsync(string filePath, CancellationToken cancellationToken = default)
    {
        long size = 0;
        string? readError = null;
        try
        {
            size = new FileInfo(filePath).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            readError = ex.Message;
        }

        var type = FileTypeDetector.Detect(filePath);
        HeuristicVerdict? heuristicVerdict = null;
        var matches = new List<Detection>();

        try
        {
            heuristicVerdict = HeuristicScanner.AnalyzeFile(filePath, _heuristicOptions, cancellationToken);

            // 签名匹配（流式，返回首个命中）。
            var detection = StreamingSignatureMatcher.MatchFile(
                filePath, _signatures.Rules, long.MaxValue, cancellationToken: cancellationToken);
            if (detection is not null)
            {
                matches.Add(detection);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 典型场景：Windows Defender 阻止读取含恶意特征的文件（HRESULT 0x800704EC）。
            readError ??= ex.Message;
        }

        var sha256 = heuristicVerdict?.Sha256 ?? "";
        if (string.IsNullOrEmpty(sha256) && string.IsNullOrEmpty(readError))
        {
            try
            {
                sha256 = CloudReputationService.ComputeSha256(filePath, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                readError ??= ex.Message;
            }
        }

        var whitelisted = _signatures.Database?.IsWhitelisted(filePath) == true;

        CloudReputationResult? cloud = null;
        if (IncludeCloud && _cloud is not null && !string.IsNullOrWhiteSpace(sha256) && readError is null)
        {
            cloud = await _cloud.CheckAsync(sha256, cancellationToken).ConfigureAwait(false);
        }

        return new FileAnalysisReport
        {
            FilePath = filePath,
            FileSize = size,
            Sha256 = sha256,
            DetectedType = type.Description,
            ExtensionMismatch = type.ExtensionMismatch,
            Whitelisted = whitelisted,
            SignatureMatches = matches,
            Heuristics = heuristicVerdict,
            Cloud = cloud,
            ReadError = readError
        };
    }
}
