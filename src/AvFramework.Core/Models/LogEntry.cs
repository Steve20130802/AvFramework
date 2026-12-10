namespace AvFramework.Core.Models;

/// <summary>一条应用日志。</summary>
public sealed class LogEntry
{
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.Now;
    public LogCategory Category { get; set; }
    public string Level { get; set; } = "INFO";
    public string Message { get; set; } = "";
    public string? FilePath { get; set; }

    public string TimeText => Timestamp.ToString("yyyy-MM-dd HH:mm:ss");
    public string CategoryText => Category switch
    {
        LogCategory.Scan => "扫描",
        LogCategory.Quarantine => "隔离",
        LogCategory.RealTime => "实时",
        LogCategory.System => "系统",
        _ => Category.ToString()
    };
    public string Display => $"{TimeText} [{CategoryText}/{Level}] {Message}";
}
