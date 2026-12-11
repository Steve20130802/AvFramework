using AvFramework.Core.Models;
using AvFramework.Core.Scanning;

namespace AvFramework.Core.Heuristics;

/// <summary>
/// 把启发式评分接入扫描管线（<see cref="IFileAnalyzer"/>）。
///
/// 只有评分越过阈值时才产出 <see cref="Detection"/>；未越阈值时不产生噪音。
/// 产出的结论携带 <see cref="Detection.RiskScore"/> 与证据，并且
/// **默认不允许自动隔离**（<see cref="Detection.AutoQuarantineAllowed"/> = false），
/// 由用户在界面上复核后再决定是否处置。
/// </summary>
public sealed class HeuristicAnalyzer : IFileAnalyzer
{
    private readonly HeuristicOptions _options;

    public HeuristicAnalyzer(HeuristicOptions? options = null) => _options = options ?? new HeuristicOptions();

    public string Name => "Heuristic";

    /// <summary>界面与自检读取的实时参数（共享引用，修改后立即生效）。</summary>
    public HeuristicOptions Options => _options;

    public ValueTask<Detection?> AnalyzeAsync(string filePath, CancellationToken cancellationToken = default)
    {
        if (!_options.Enabled)
        {
            return ValueTask.FromResult<Detection?>(null);
        }

        return new ValueTask<Detection?>(Task.Run(() => Analyze(filePath, cancellationToken), cancellationToken));
    }

    private Detection? Analyze(string filePath, CancellationToken cancellationToken)
    {
        var verdict = HeuristicScanner.AnalyzeFile(filePath, _options, cancellationToken);
        if (!verdict.IsSuspicious)
        {
            return null;
        }

        var top = verdict.Indicators.Count > 0 ? verdict.Indicators[0] : null;
        return new Detection
        {
            FilePath = filePath,
            RuleId = "HEUR.RiskScore",
            RuleName = top is null ? "可疑文件（启发式评分）" : $"可疑文件：{top.Description}",
            Description = verdict.Summary,
            Severity = verdict.Score >= 85 ? ThreatSeverity.Critical
                : verdict.Score >= 70 ? ThreatSeverity.High
                : ThreatSeverity.Medium,
            MatchDetail = string.Join("; ", verdict.Indicators.Select(i =>
                string.IsNullOrEmpty(i.Evidence) ? i.Description : $"{i.Description}[{i.Evidence}]")),
            Sha256 = verdict.Sha256,
            FileSize = verdict.FileSize,
            Engine = "Heuristic",
            RiskScore = verdict.Score,
            AutoQuarantineAllowed = _options.AllowAutoQuarantine
        };
    }
}
