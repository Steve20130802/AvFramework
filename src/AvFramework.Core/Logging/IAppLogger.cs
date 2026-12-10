namespace AvFramework.Core.Logging;

using AvFramework.Core.Models;

/// <summary>应用日志接口。实现需保证线程安全，写日志失败不能影响扫描/隔离主流程。</summary>
public interface IAppLogger
{
    string LogDirectory { get; }

    void Log(LogCategory category, string level, string message, string? filePath = null);

    /// <summary>读取内存中的最近日志。</summary>
    IReadOnlyList<LogEntry> Tail(LogCategory? category, int max = 200);
}
