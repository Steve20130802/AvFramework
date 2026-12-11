using AvFramework.Core.Models;
using AvFramework.Core.Scanning;

namespace AvFramework.Core.Cloud;

/// <summary>
/// 把云查杀接入扫描管线：对指定扩展名/大小的文件计算哈希并查询云端共识。
///
/// 门控顺序（先便宜后昂贵）：
/// 1. 云查杀未启用 → 直接跳过，零开销；
/// 2. 扩展名不在 <see cref="CloudConsensusOptions.QueryExtensions"/> 内 → 跳过（不把文档哈希外发）；
/// 3. 命中缓存 → 不发请求；
/// 4. 超过本地限流 → 跳过。
/// </summary>
public sealed class CloudFileAnalyzer : IFileAnalyzer
{
    private readonly CloudReputationService _service;

    public CloudFileAnalyzer(CloudReputationService service) =>
        _service = service ?? throw new ArgumentNullException(nameof(service));

    public string Name => "Cloud";

    public async ValueTask<Detection?> AnalyzeAsync(string filePath, CancellationToken cancellationToken = default)
    {
        var options = _service.Options;
        if (!options.Enabled || !options.ShouldQuery(filePath))
        {
            return null;
        }

        CloudReputationResult result;
        try
        {
            result = await _service.CheckFileAsync(filePath, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // 云查证是增强项，任何意外都不应中断扫描。
            return null;
        }

        if (result.Status == CloudVerdictStatus.Malicious)
        {
            return BuildDetection(filePath, result, result.Positives >= 10 ? ThreatSeverity.Critical : ThreatSeverity.High);
        }

        if (options.ReportSuspicious && result.Status == CloudVerdictStatus.Suspicious)
        {
            return BuildDetection(filePath, result, ThreatSeverity.Low);
        }

        return null;
    }

    private static Detection BuildDetection(string filePath, CloudReputationResult result, ThreatSeverity severity)
    {
        long size = 0;
        try
        {
            size = new FileInfo(filePath).Length;
        }
        catch
        {
            // 忽略：体积仅用于展示。
        }

        var name = string.IsNullOrWhiteSpace(result.ThreatName) ? "多引擎共识" : result.ThreatName;
        var detail = $"{result.Message}；来源：{string.Join(", ", result.Sources)}" +
                     (result.FromCache ? "；缓存命中" : "");

        return new Detection
        {
            FilePath = filePath,
            RuleId = "CLOUD.Consensus",
            RuleName = "云端判黑：" + name,
            Description = detail,
            Severity = severity,
            MatchDetail = detail,
            Sha256 = result.Sha256,
            FileSize = size,
            Engine = "Cloud",
            RiskScore = result.TotalEngines > 0
                ? (int)Math.Clamp(result.Positives * 100.0 / result.TotalEngines, 0, 100)
                : 0,
            AutoQuarantineAllowed = result.AllowsAutoQuarantine
        };
    }
}
