using AvFramework.Core.Logging;
using AvFramework.Core.Models;
using AvFramework.Core.Quarantine;
using Xunit;

namespace AvFramework.Core.Tests;

public class QuarantineServiceTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    private QuarantineService Create(out string quarantineDir)
    {
        quarantineDir = _ws.GetPath("quarantine");
        return new QuarantineService(quarantineDir);
    }

    private static Detection DetectionFor(string fileName) => new()
    {
        FilePath = fileName,
        RuleName = "测试威胁",
        RuleId = "T-1",
        Severity = ThreatSeverity.High
    };

    [Fact]
    public async Task Quarantine_MovesFileAndObfuscatesCopy()
    {
        var original = _ws.WriteFile("evil.bin", "malicious bytes");
        var originalBytes = File.ReadAllBytes(original);
        var service = Create(out var qDir);

        var item = await service.QuarantineAsync(original, DetectionFor("evil.bin"));

        Assert.False(File.Exists(original));
        var stored = Path.Combine(qDir, item.StoredFile);
        Assert.True(File.Exists(stored));
        Assert.NotEqual(originalBytes, File.ReadAllBytes(stored));
        Assert.Equal(originalBytes.Length, item.Size);
        Assert.Equal(QuarantineStatus.Quarantined, item.Status);
    }

    [Fact]
    public async Task Restore_PutsFileBackWithIdenticalContent()
    {
        var original = _ws.WriteFile("evil.bin", "malicious bytes");
        var originalBytes = File.ReadAllBytes(original);
        var service = Create(out _);

        var item = await service.QuarantineAsync(original, DetectionFor("evil.bin"));
        var restored = await service.RestoreAsync(item.Id);

        Assert.NotNull(restored);
        Assert.Equal(original, restored!.RestoredPath);
        Assert.Equal(originalBytes, File.ReadAllBytes(restored.RestoredPath!));
        Assert.Equal(QuarantineStatus.Restored, service.GetItems().Single().Status);
    }

    [Fact]
    public async Task Restore_ToOccupiedPath_UsesUniqueName()
    {
        var original = _ws.WriteFile("evil.bin", "v1");
        var service = Create(out _);
        var item = await service.QuarantineAsync(original, DetectionFor("evil.bin"));

        _ws.WriteFile("evil.bin", "v2 - already here");
        var restored = await service.RestoreAsync(item.Id);

        Assert.NotNull(restored);
        Assert.NotEqual(original, restored!.RestoredPath);
        Assert.Equal("v2 - already here", File.ReadAllText(original));
    }

    [Fact]
    public async Task Restore_AfterDelete_IsRejected()
    {
        var original = _ws.WriteFile("evil.bin", "x");
        var service = Create(out _);
        var item = await service.QuarantineAsync(original, DetectionFor("evil.bin"));

        Assert.True(await service.DeleteAsync(item.Id));
        Assert.Null(await service.RestoreAsync(item.Id));
    }

    [Fact]
    public async Task Delete_RemovesStoredCopyAndMarksDeleted()
    {
        var original = _ws.WriteFile("evil.bin", "x");
        var service = Create(out var qDir);
        var item = await service.QuarantineAsync(original, DetectionFor("evil.bin"));

        var deleted = await service.DeleteAsync(item.Id);

        Assert.True(deleted);
        Assert.False(File.Exists(Path.Combine(qDir, item.StoredFile)));
        Assert.Equal(QuarantineStatus.Deleted, service.GetItems().Single().Status);
    }

    [Fact]
    public async Task Index_IsPersistedAcrossInstances()
    {
        var original = _ws.WriteFile("evil.bin", "x");
        var first = Create(out var qDir);
        var item = await first.QuarantineAsync(original, DetectionFor("evil.bin"));

        var second = new QuarantineService(qDir);
        var reloaded = Assert.Single(second.GetItems());

        Assert.Equal(item.Id, reloaded.Id);
        Assert.Equal(item.Sha256, reloaded.Sha256);
        Assert.Equal(original, reloaded.OriginalPath);
    }

    [Fact]
    public async Task Quarantine_MissingFile_ThrowsAndLeavesNoStrayCopy()
    {
        var service = Create(out var qDir);

        await Assert.ThrowsAsync<FileNotFoundException>(() =>
            service.QuarantineAsync(_ws.GetPath("missing.bin"), DetectionFor("missing.bin")));

        Assert.Empty(service.GetItems());
        Assert.Empty(Directory.GetFiles(qDir, "*.qtn"));
    }

    [Fact]
    public async Task Quarantine_WritesAuditLog()
    {
        var logger = new RecordingLogger();
        var service = new QuarantineService(_ws.GetPath("quarantine"), logger);
        var original = _ws.WriteFile("evil.bin", "x");

        await service.QuarantineAsync(original, DetectionFor("evil.bin"));

        var entry = Assert.Single(logger.Entries, e => e.Category == LogCategory.Quarantine);
        Assert.Equal("WARN", entry.Level);
        Assert.Contains("evil.bin", entry.Message);
    }
}
