using AvFramework.Core.Logging;
using AvFramework.Core.Models;

namespace AvFramework.Core.Tests;

/// <summary>每个测试独占的临时工作目录，Dispose 时递归删除。</summary>
internal sealed class TempWorkspace : IDisposable
{
    public string Root { get; }

    public TempWorkspace()
    {
        Root = Path.Combine(Path.GetTempPath(), "avfw-test-" + Guid.NewGuid().ToString("N")[..12]);
        Directory.CreateDirectory(Root);
    }

    public string GetPath(params string[] parts) =>
        System.IO.Path.Combine(new[] { Root }.Concat(parts).ToArray());

    public string WriteFile(string relativePath, string content)
    {
        var full = GetPath(relativePath.Split('/'));
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        return full;
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Root))
            {
                Directory.Delete(Root, recursive: true);
            }
        }
        catch
        {
            // 测试清理失败不影响断言结果。
        }
    }
}

/// <summary>在内存里记录日志调用的桩，用于断言“是否留痕”。</summary>
internal sealed class RecordingLogger : IAppLogger
{
    private readonly List<LogEntry> _entries = new();
    private readonly object _gate = new();

    public string LogDirectory { get; }

    public RecordingLogger(string? logDirectory = null)
    {
        LogDirectory = logDirectory ?? Path.GetTempPath();
    }

    public IReadOnlyList<LogEntry> Entries
    {
        get
        {
            lock (_gate)
            {
                return _entries.ToList();
            }
        }
    }

    public void Log(LogCategory category, string level, string message, string? filePath = null)
    {
        lock (_gate)
        {
            _entries.Add(new LogEntry
            {
                Timestamp = DateTimeOffset.Now,
                Category = category,
                Level = level,
                Message = message,
                FilePath = filePath
            });
        }
    }

    public IReadOnlyList<LogEntry> Tail(LogCategory? category, int max = 200)
    {
        lock (_gate)
        {
            return _entries
                .Where(e => category is null || e.Category == category)
                .TakeLast(max)
                .ToList();
        }
    }
}

internal static class SampleRules
{
    public const string ThreatMarker = "AVFRAMEWORK-DEMO-THREAT-BETA";
    public const string HexMarker = "AVFRAMEWORK-DEMO-THREAT";

    public static List<SignatureRule> Create() => new()
    {
        new SignatureRule
        {
            Id = "T-TEXT",
            Name = "文本规则",
            Kind = SignatureKind.TextPattern,
            Pattern = ThreatMarker,
            Severity = ThreatSeverity.High
        },
        new SignatureRule
        {
            Id = "T-HEX",
            Name = "十六进制规则",
            Kind = SignatureKind.HexPattern,
            // "AVFRAMEWORK-DEMO-THREAT"
            Pattern = "41 56 46 52 41 4D 45 57 4F 52 4B 2D 44 45 4D 4F 2D 54 48 52 45 41 54",
            Severity = ThreatSeverity.Medium
        },
        new SignatureRule
        {
            Id = "T-REGEX",
            Name = "正则规则",
            Kind = SignatureKind.Regex,
            Pattern = "(?i)AVFRAMEWORK-DEMO-REGEX",
            Severity = ThreatSeverity.Low
        }
    };
}
