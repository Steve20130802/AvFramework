using System.Text;
using AvFramework.Core.Models;
using AvFramework.Core.Scanning;
using AvFramework.Core.Signatures;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// 用内存特征库驱动真实 ScanEngine。特征库本身单测见 <see cref="SignatureStoreTests"/>，
/// 这里只验证扫描编排（枚举、并发、取消、错误留痕）。
/// </summary>
public class ScanEngineTests : IDisposable
{
    private readonly TempWorkspace _ws = new();
    private readonly StubSignatureStore _store;

    public ScanEngineTests()
    {
        _store = new StubSignatureStore(SampleRules.Create());
    }

    public void Dispose() => _ws.Dispose();

    private ScanEngine CreateEngine(RecordingLogger? logger = null) =>
        new(new IFileAnalyzer[] { new SignatureFileAnalyzer(_store) }, logger);

    private void CreateDemoTree()
    {
        _ws.WriteFile("hello.txt", "benign text");
        _ws.WriteFile("sub/another.txt", "benign in sub");
        _ws.WriteFile("threat.bin", "header:" + SampleRules.ThreatMarker + ":footer");
    }

    [Fact]
    public async Task DirectoryScan_FindsThreatAndDoesNotFlagBenign()
    {
        CreateDemoTree();

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 4
        });

        Assert.False(result.Canceled);
        Assert.Equal(3, result.FilesScanned);
        var detection = Assert.Single(result.Detections);
        Assert.Equal("threat.bin", detection.FileName);
        Assert.True(result.IsComplete);
    }

    [Fact]
    public async Task SingleFileScan_ScansExactlyOneFile()
    {
        CreateDemoTree();

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.File,
            Paths = new() { _ws.GetPath("threat.bin") },
            ThreadCount = 1
        });

        Assert.Equal(1, result.FilesScanned);
        Assert.Single(result.Detections);
    }

    [Fact]
    public async Task MissingTargetFile_IsRecordedAsErrorNotSilentlyIgnored()
    {
        var logger = new RecordingLogger();
        var missing = _ws.GetPath("nope.bin");

        var result = await CreateEngine(logger).ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.File,
            Paths = new() { missing },
            ThreadCount = 1
        });

        Assert.Equal(1, result.Errors);
        Assert.False(result.IsComplete);
        var error = Assert.Single(result.ErrorDetails);
        Assert.Equal(missing, error.Path);
        Assert.Contains(logger.Entries, e => e.Level == "ERROR" && e.FilePath == missing);
    }

    [Fact]
    public async Task MissingTargetDirectory_IsRecordedAsError()
    {
        var logger = new RecordingLogger();
        var missing = _ws.GetPath("no-such-dir");

        var result = await CreateEngine(logger).ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { missing },
            ThreadCount = 1
        });

        Assert.Equal(1, result.Errors);
        var error = Assert.Single(result.ErrorDetails);
        Assert.Equal("目标目录不存在", error.Kind);
        Assert.Contains(logger.Entries, e => e.Level == "ERROR");
    }

    [Fact]
    public async Task NoEnumerationErrors_LeavesErrorDetailsEmpty()
    {
        CreateDemoTree();

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 2
        });

        Assert.Empty(result.ErrorDetails);
        Assert.Equal(0, result.Errors);
        Assert.True(result.IsComplete);
    }

    [Fact]
    public async Task IncludeExtensions_LimitsScannedFiles()
    {
        _ws.WriteFile("a.bin", SampleRules.ThreatMarker);
        _ws.WriteFile("b.txt", SampleRules.ThreatMarker);

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 1,
            IncludeExtensions = new() { ".bin" }
        });

        Assert.Equal(1, result.FilesScanned);
        Assert.Equal("a.bin", Assert.Single(result.Detections).FileName);
    }

    [Fact]
    public async Task OversizedFile_IsSkipped()
    {
        var path = _ws.WriteFile("big.txt", new string('A', 4096));

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 1,
            MaxFileSizeBytes = 100
        });

        Assert.Equal(0, result.FilesScanned);
        Assert.Equal(1, result.FilesSkipped);
        File.Exists(path);
    }

    [Fact]
    public async Task AlreadyCanceledToken_ReturnsCanceledResult()
    {
        for (var i = 0; i < 200; i++)
        {
            _ws.WriteFile($"f{i}.txt", "x");
        }

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 1
        }, cts.Token);

        Assert.True(result.Canceled);
        Assert.False(result.IsComplete);
    }

    [Fact]
    public async Task Progress_IsReportedAndReachesTotal()
    {
        for (var i = 0; i < 50; i++)
        {
            _ws.WriteFile($"f{i}.txt", "x");
        }

        var engine = CreateEngine();
        var reports = new List<ScanProgress>();
        engine.ProgressChanged += (_, p) =>
        {
            lock (reports)
            {
                reports.Add(p);
            }
        };

        await engine.ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 2
        });

        lock (reports)
        {
            Assert.NotEmpty(reports);
            Assert.Contains(reports, r => r.FilesTotal == 50);
            Assert.Equal(100.0, reports[^1].Percent, 3);
        }
    }

    [Fact]
    public async Task ManyFiles_Multithreaded_IsConsistent()
    {
        for (var i = 0; i < 300; i++)
        {
            _ws.WriteFile($"dir{i % 7}/f{i}.txt",
                i % 10 == 0 ? SampleRules.ThreatMarker : "benign");
        }

        var result = await CreateEngine().ScanAsync(new ScanRequest
        {
            Kind = ScanTargetKind.Directory,
            Paths = new() { _ws.Root },
            ThreadCount = 8
        });

        Assert.Equal(300, result.FilesScanned);
        Assert.Equal(30, result.Detections.Count);
        Assert.Equal(result.Detections.Count, result.Detections.Select(d => d.FilePath).Distinct().Count());
    }

    /// <summary>内存特征库桩，避免测试依赖磁盘上的 signatures.json。</summary>
    private sealed class StubSignatureStore : ISignatureStore
    {
        public StubSignatureStore(IReadOnlyList<SignatureRule> rules) => Rules = rules;

        public IReadOnlyList<SignatureRule> Rules { get; }
        public string FilePath => "<memory>";

        public void Load() { }
        public void Reload() { }
    }
}
