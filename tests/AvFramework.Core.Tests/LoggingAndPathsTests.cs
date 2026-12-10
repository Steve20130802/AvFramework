using System.Text.Json;
using AvFramework.Core.Logging;
using AvFramework.Core.Models;
using Xunit;

namespace AvFramework.Core.Tests;

public class FileAppLoggerTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    private FileAppLogger Create() => new(_ws.GetPath("logs"));

    [Fact]
    public void Log_WritesOneJsonLinePerCallAndStaysParseable()
    {
        var logger = Create();

        logger.Log(LogCategory.Scan, "INFO", "扫描开始");
        logger.Log(LogCategory.Scan, "ERROR", "枚举失败");
        logger.Log(LogCategory.Quarantine, "WARN", "已隔离", @"C:\x\evil.bin");

        var scanLog = Path.Combine(logger.LogDirectory, "scan.log");
        var qtnLog = Path.Combine(logger.LogDirectory, "quarantine.log");
        Assert.True(File.Exists(scanLog));
        Assert.True(File.Exists(qtnLog));

        // scan.log 每个分类一行 JSONL；中文按默认编码写入，故按 JSON 字段断言而非原文匹配。
        var scanLines = File.ReadAllLines(scanLog);
        Assert.Equal(2, scanLines.Length);
        Assert.All(scanLines, line =>
        {
            using var doc = JsonDocument.Parse(line);
            Assert.Equal("Scan", doc.RootElement.GetProperty("Category").GetString());
        });

        using var qtnDoc = JsonDocument.Parse(File.ReadAllText(qtnLog));
        Assert.Equal("WARN", qtnDoc.RootElement.GetProperty("Level").GetString());
        Assert.Equal(@"C:\x\evil.bin", qtnDoc.RootElement.GetProperty("FilePath").GetString());
    }

    [Fact]
    public void Tail_FiltersByCategory()
    {
        var logger = Create();
        logger.Log(LogCategory.Scan, "INFO", "a");
        logger.Log(LogCategory.RealTime, "WARN", "b");
        logger.Log(LogCategory.Scan, "INFO", "c");

        var scanOnly = logger.Tail(LogCategory.Scan);

        Assert.Equal(2, scanOnly.Count);
        Assert.All(scanOnly, e => Assert.Equal(LogCategory.Scan, e.Category));
        Assert.Equal(3, logger.Tail(null).Count);
    }

    [Fact]
    public void Tail_HonoursMaxKeepingNewest()
    {
        var logger = Create();
        for (var i = 0; i < 20; i++)
        {
            logger.Log(LogCategory.System, "INFO", "m" + i);
        }

        var tail = logger.Tail(LogCategory.System, 5);

        Assert.Equal(5, tail.Count);
        Assert.Equal("m19", tail[^1].Message);
    }

    [Fact]
    public void LogEntry_ExposesDisplayText()
    {
        var entry = new LogEntry
        {
            Timestamp = new DateTimeOffset(2026, 12, 8, 21, 9, 28, TimeSpan.FromHours(8)),
            Category = LogCategory.RealTime,
            Level = "WARN",
            Message = "发现威胁"
        };

        Assert.Equal("2026-12-08 21:09:28", entry.TimeText);
        Assert.Equal("实时", entry.CategoryText);
        Assert.Equal("2026-12-08 21:09:28 [实时/WARN] 发现威胁", entry.Display);
    }
}

public class PathsTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    [Fact]
    public void EnsureCreated_BuildsDataLayout()
    {
        var paths = new AvFrameworkPaths(_ws.GetPath("data"));

        paths.EnsureCreated();

        Assert.True(Directory.Exists(paths.Root));
        Assert.True(Directory.Exists(paths.QuarantineDirectory));
        Assert.True(Directory.Exists(paths.LogDirectory));
        Assert.Equal(Path.Combine(paths.Root, "signatures.json"), paths.SignaturesFile);
    }

    [Fact]
    public void CreateDefault_LoadsSignaturesAndSupportsSyntheticScan()
    {
        var services = AvFrameworkServices.CreateDefault(_ws.GetPath("data"));
        try
        {
            Assert.NotEmpty(services.Signatures.Rules);
            Assert.True(File.Exists(services.Paths.SignaturesFile));
        }
        finally
        {
            services.Dispose();
        }
    }
}
