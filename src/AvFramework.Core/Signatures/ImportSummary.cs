namespace AvFramework.Core.Signatures;

/// <summary>批量导入（如恶意哈希源）的汇总结果，供 CLI / 界面直接展示。</summary>
public sealed class SignatureImportSummary
{
    public bool Ok { get; init; }
    public string Message { get; init; } = "";

    /// <summary>从上游拉取到的条目数。</summary>
    public int Fetched { get; init; }

    /// <summary>新增或更新的规则数。</summary>
    public int Added { get; init; }

    /// <summary>被校验拒绝的规则数。</summary>
    public int Rejected { get; init; }
}
