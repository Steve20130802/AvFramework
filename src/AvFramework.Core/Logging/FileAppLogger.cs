using System.Text.Json;
using System.Text.Json.Serialization;
using AvFramework.Core.Models;

namespace AvFramework.Core.Logging;

/// <summary>
/// 文件日志：每个分类一个 JSONL 文件（scan.log / quarantine.log / realtime.log / system.log），
/// 同时在内存中保留最近若干条供界面展示。
/// </summary>
public sealed class FileAppLogger : IAppLogger
{
    private const int MaxBuffer = 5000;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly object _gate = new();
    private readonly LinkedList<LogEntry> _buffer = new();

    public string LogDirectory { get; }

    public FileAppLogger(string logDirectory)
    {
        LogDirectory = logDirectory;
        Directory.CreateDirectory(logDirectory);
    }

    public void Log(LogCategory category, string level, string message, string? filePath = null)
    {
        var entry = new LogEntry
        {
            Timestamp = DateTimeOffset.Now,
            Category = category,
            Level = level,
            Message = message,
            FilePath = filePath
        };

        lock (_gate)
        {
            _buffer.AddLast(entry);
            while (_buffer.Count > MaxBuffer)
            {
                _buffer.RemoveFirst();
            }

            try
            {
                var file = Path.Combine(LogDirectory, category.ToString().ToLowerInvariant() + ".log");
                File.AppendAllText(file, JsonSerializer.Serialize(entry, JsonOptions) + Environment.NewLine);
            }
            catch
            {
                // 日志写入失败不应影响主流程。
            }
        }
    }

    public IReadOnlyList<LogEntry> Tail(LogCategory? category, int max = 200)
    {
        lock (_gate)
        {
            return _buffer
                .Where(e => category is null || e.Category == category)
                .TakeLast(Math.Max(1, max))
                .ToList();
        }
    }
}
