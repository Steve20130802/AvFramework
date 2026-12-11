namespace AvFramework.Core.Heuristics;

/// <summary>
/// 启发式灵敏度。灵敏度只移动判定阈值，不改变各指标的权重，
/// 这样"为什么可疑"的解释在三种档位下保持一致。
/// </summary>
public enum HeuristicSensitivity
{
    /// <summary>宽松：只有非常明显的恶意结构才会告警（适合装了大量开发工具/绿色软件的机器）。</summary>
    Lenient,

    /// <summary>平衡：默认档位，只对"多项恶意结构叠加"的文件告警。</summary>
    Balanced,

    /// <summary>严格：宁可多报，适合抽查未知样本。</summary>
    Aggressive
}

/// <summary>启发式引擎参数。</summary>
public sealed class HeuristicOptions
{
    /// <summary>是否启用启发式分析。</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>灵敏度（决定告警阈值）。</summary>
    public HeuristicSensitivity Sensitivity { get; set; } = HeuristicSensitivity.Balanced;

    /// <summary>
    /// 启发式结论是否允许被实时防护自动隔离。
    ///
    /// **默认 false**：启发式是统计型判断，不是确定性命中，
    /// 让它直接处置用户文件等于把误报变成数据丢失，因此默认只告警。
    /// </summary>
    public bool AllowAutoQuarantine { get; set; }

    /// <summary>单个文件最多读取多少字节用于分析（控制内存峰值）。</summary>
    public int MaxAnalyzedBytes { get; set; } = 32 * 1024 * 1024;

    /// <summary>当前灵敏度对应的告警阈值（0-100 分）。</summary>
    public int Threshold => Sensitivity switch
    {
        HeuristicSensitivity.Lenient => 72,
        HeuristicSensitivity.Aggressive => 42,
        _ => 55
    };

    public HeuristicOptions Clone() => new()
    {
        Enabled = Enabled,
        Sensitivity = Sensitivity,
        AllowAutoQuarantine = AllowAutoQuarantine,
        MaxAnalyzedBytes = MaxAnalyzedBytes
    };

    public void Normalize()
    {
        MaxAnalyzedBytes = Math.Clamp(MaxAnalyzedBytes, 64 * 1024, 256 * 1024 * 1024);
        if (!Enum.IsDefined(typeof(HeuristicSensitivity), Sensitivity))
        {
            Sensitivity = HeuristicSensitivity.Balanced;
        }
    }
}

/// <summary>一条命中的启发式指标。保留具体证据是为了让结论可复核，而不是只给一个黑箱分数。</summary>
public sealed class HeuristicIndicator
{
    public string Id { get; init; } = "";
    public string Description { get; init; } = "";
    public string Evidence { get; init; } = "";
    public int Weight { get; init; }
}

/// <summary>一个文件的启发式分析结果。</summary>
public sealed class HeuristicVerdict
{
    public string FilePath { get; init; } = "";

    /// <summary>内容类型判定：PE / Script / Text / Binary / Empty。</summary>
    public string FileType { get; init; } = "Binary";

    public string Sha256 { get; init; } = "";
    public long FileSize { get; init; }
    public int Score { get; init; }
    public int Threshold { get; init; }
    public bool IsSuspicious { get; init; }
    public IReadOnlyList<HeuristicIndicator> Indicators { get; init; } = Array.Empty<HeuristicIndicator>();

    public string Summary
    {
        get
        {
            if (Indicators.Count == 0)
            {
                return $"未发现可疑结构（风险分 0，阈值 {Threshold}）";
            }

            var top = string.Join("、", Indicators
                .OrderByDescending(i => i.Weight)
                .Take(4)
                .Select(i => $"{i.Description}(+{i.Weight})"));
            return $"风险分 {Score}/100（阈值 {Threshold}）：{top}";
        }
    }
}
