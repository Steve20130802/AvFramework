namespace AvFramework.Core.Models;

/// <summary>隔离区中的一条记录。文件本体存放在隔离目录，索引写入 index.json。</summary>
public sealed class QuarantineItem
{
    public string Id { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string FileName { get; set; } = "";
    public string StoredFile { get; set; } = "";
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
    public string ThreatName { get; set; } = "";
    public string RuleId { get; set; } = "";
    public ThreatSeverity Severity { get; set; }
    public DateTimeOffset QuarantinedAt { get; set; } = DateTimeOffset.Now;
    public QuarantineStatus Status { get; set; } = QuarantineStatus.Quarantined;
    public DateTimeOffset? StatusChangedAt { get; set; }
    public string? RestoredPath { get; set; }

    public string QuarantinedAtText => QuarantinedAt.ToString("yyyy-MM-dd HH:mm:ss");
    public string SeverityText => Severity.ToString();
    public string StatusText => Status switch
    {
        QuarantineStatus.Quarantined => "已隔离",
        QuarantineStatus.Restored => "已还原",
        QuarantineStatus.Deleted => "已删除",
        _ => Status.ToString()
    };

    public string SizeText => Size switch
    {
        < 1024 => $"{Size} B",
        < 1024 * 1024 => $"{Size / 1024.0:F1} KB",
        _ => $"{Size / 1024.0 / 1024.0:F2} MB"
    };
}
