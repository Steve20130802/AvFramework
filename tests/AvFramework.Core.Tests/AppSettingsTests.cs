using AvFramework.Core.RealTime;
using AvFramework.Core.Settings;
using Xunit;

namespace AvFramework.Core.Tests;

public class AppSettingsTests : IDisposable
{
    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    private AppSettingsStore CreateStore() => new(_ws.GetPath("settings.json"));

    [Fact]
    public void Load_WhenMissing_ReturnsSafeDefaults()
    {
        var settings = CreateStore().Load();

        Assert.True(settings.AutoQuarantine, "自动防护应默认开启");
        Assert.Equal(AutoStartMode.Disabled, settings.AutoStart);
        Assert.False(settings.StartRealTimeOnLaunch);
    }

    [Fact]
    public void SaveThenLoad_RoundTrips()
    {
        var store = CreateStore();
        var settings = new AppSettings
        {
            AutoQuarantine = false,
            AutoStart = AutoStartMode.CurrentUser,
            StartRealTimeOnLaunch = true,
            RealTimePaths = new List<string> { @"C:\a", @"C:\b" },
            MaxConcurrentAnalyzes = 3
        };

        store.Save(settings);
        var loaded = store.Load();

        Assert.False(loaded.AutoQuarantine);
        Assert.Equal(AutoStartMode.CurrentUser, loaded.AutoStart);
        Assert.True(loaded.StartRealTimeOnLaunch);
        Assert.Equal(new[] { @"C:\a", @"C:\b" }, loaded.RealTimePaths);
        Assert.Equal(3, loaded.MaxConcurrentAnalyzes);
    }

    [Fact]
    public void Load_WhenCorrupt_FallsBackToDefaultsWithoutThrowing()
    {
        var store = CreateStore();
        Directory.CreateDirectory(Path.GetDirectoryName(store.FilePath)!);
        File.WriteAllText(store.FilePath, "{ this is not json ]]]");

        var settings = store.Load();

        Assert.True(settings.AutoQuarantine);
        Assert.Equal(AutoStartMode.Disabled, settings.AutoStart);
    }

    [Fact]
    public void Normalize_ClampsInvalidValues()
    {
        var settings = new AppSettings
        {
            MaxConcurrentAnalyzes = 0,
            RealTimePaths = new List<string> { @"C:\a", @"C:\a", "   ", @"C:\b" },
            AutoStart = (AutoStartMode)99
        };

        settings.Normalize();

        Assert.Equal(1, settings.MaxConcurrentAnalyzes);
        Assert.Equal(2, settings.RealTimePaths.Count);
        Assert.Equal(AutoStartMode.Disabled, settings.AutoStart);
    }

    [Fact]
    public void Save_IsAtomic_LeavesNoTempFile()
    {
        var store = CreateStore();
        store.Save(new AppSettings { MaxConcurrentAnalyzes = 2 });

        Assert.True(File.Exists(store.FilePath));
        Assert.False(File.Exists(store.FilePath + ".tmp"));
    }
}

public class RealTimeSettingsTests
{
    [Fact]
    public void Defaults_TargetLowMemoryAndAutoProtection()
    {
        var settings = new RealTimeSettings();

        Assert.True(settings.AutoQuarantine);
        Assert.InRange(settings.MaxConcurrentAnalyzes, 1, 4);
        Assert.True(settings.MaxDebounceEntries > 0);
    }

    [Fact]
    public void Normalize_ClampsUnsafeValues()
    {
        var settings = new RealTimeSettings
        {
            MaxConcurrentAnalyzes = 9999,
            DebounceMs = -5,
            MaxDebounceEntries = 0
        };

        settings.Normalize();

        Assert.Equal(64, settings.MaxConcurrentAnalyzes);
        Assert.Equal(0, settings.DebounceMs);
        Assert.Equal(64, settings.MaxDebounceEntries);
    }

    [Fact]
    public void Clone_IsIndependentCopy()
    {
        var original = new RealTimeSettings { AutoQuarantine = true };
        var clone = original.Clone();

        clone.AutoQuarantine = false;

        Assert.True(original.AutoQuarantine);
        Assert.False(clone.AutoQuarantine);
    }
}
