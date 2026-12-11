using AvFramework.Core.Logging;
using AvFramework.Core.Models;
using AvFramework.Core.Quarantine;
using AvFramework.Core.RealTime;
using AvFramework.Core.Scanning;
using AvFramework.Core.Settings;
using AvFramework.Core.Signatures;

namespace AvFramework.Core;

/// <summary>
/// 默认服务装配：把配置、特征库、日志、隔离区、扫描引擎、实时防护、开机自启串起来。
/// 界面与自检都只依赖这里的组合根，便于后续替换实现（例如换成 SQLite 特征库）。
/// </summary>
public sealed class AvFrameworkServices : IDisposable
{
    public AvFrameworkPaths Paths { get; }
    public AppSettingsStore SettingsStore { get; }

    /// <summary>当前生效的应用配置。修改后调用 <see cref="SaveSettings"/> 持久化。</summary>
    public AppSettings Settings { get; }

    public ISignatureStore Signatures { get; }
    public IAppLogger Logger { get; }
    public IQuarantineService Quarantine { get; }
    public IScanEngine Scanner { get; }
    public IRealTimeProtection RealTime { get; }
    /// <summary>获取开机自启管理器（仅 Windows 有意义）。</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public AutoStartManager AutoStart { get; }

    private AvFrameworkServices(
        AvFrameworkPaths paths,
        AppSettingsStore settingsStore,
        AppSettings settings,
        ISignatureStore signatures,
        IAppLogger logger,
        IQuarantineService quarantine,
        IScanEngine scanner,
        IRealTimeProtection realTime,
        AutoStartManager autoStart)
    {
        Paths = paths;
        SettingsStore = settingsStore;
        Settings = settings;
        Signatures = signatures;
        Logger = logger;
        Quarantine = quarantine;
        Scanner = scanner;
        RealTime = realTime;
        AutoStart = autoStart;
    }

    public static AvFrameworkServices CreateDefault(string? dataRoot = null, AutoStartManager? autoStart = null)
    {
        var paths = new AvFrameworkPaths(dataRoot);
        paths.EnsureCreated();

        var logger = new FileAppLogger(paths.LogDirectory);
        var settingsStore = new AppSettingsStore(paths.SettingsFile);
        var settings = settingsStore.Load();

        var signatures = new JsonSignatureStore(paths.SignaturesFile);
        signatures.Load();

        var realTimeSettings = new RealTimeSettings
        {
            AutoQuarantine = settings.AutoQuarantine,
            MaxConcurrentAnalyzes = settings.MaxConcurrentAnalyzes,
            AutoQuarantineOnlyInAllowedRoots = settings.AutoQuarantineOnlyInDemoDirs,
            AllowedQuarantineRoots = ResolveDemoRoots(settings, paths.Root),
            // 自身数据目录永不告警：特征库文件内含演示规则字符串，监视它会自我告警成环。
            ExcludedPaths = new List<string> { paths.Root }
        };
        realTimeSettings.Normalize();

        var quarantine = new QuarantineService(paths.QuarantineDirectory, logger);
        var analyzer = new SignatureFileAnalyzer(signatures);
        var scanner = new ScanEngine(new IFileAnalyzer[] { analyzer }, logger, signatures.Database);
        var realTime = new FileSystemWatcherRealTimeProtection(
            new IFileAnalyzer[] { analyzer }, quarantine, logger, realTimeSettings);

        logger.Log(LogCategory.System, "INFO",
            $"服务初始化完成：数据目录 {paths.Root}，特征规则 {signatures.Rules.Count} 条，" +
            $"自动隔离={realTimeSettings.AutoQuarantine}，实时并发上限={realTimeSettings.MaxConcurrentAnalyzes}");

        return new AvFrameworkServices(
            paths, settingsStore, settings, signatures, logger, quarantine, scanner, realTime,
            autoStart ?? new AutoStartManager());
    }

    /// <summary>持久化当前配置，并把防护相关设置同步到实时防护。</summary>
    public void SaveSettings()
    {
        SettingsStore.Save(Settings);

        RealTime.Settings.AutoQuarantine = Settings.AutoQuarantine;
        RealTime.Settings.MaxConcurrentAnalyzes = Settings.MaxConcurrentAnalyzes;
        RealTime.Settings.AutoQuarantineOnlyInAllowedRoots = Settings.AutoQuarantineOnlyInDemoDirs;
        RealTime.Settings.AllowedQuarantineRoots = ResolveDemoRoots(Settings);
        RealTime.Settings.ExcludedPaths = new List<string> { Paths.Root };
        RealTime.Settings.Normalize();
    }

    /// <summary>
    /// 计算允许自动隔离的目录白名单。
    ///
    /// 安全设计：默认只允许数据目录下的 <c>demo</c> 子目录。
    /// 绝不把用户主目录（下载/文档/桌面）作为自动隔离范围——
    /// 内置特征库是演示标记，对真实目录自动隔离会误伤真实文件
    /// （曾因此在测试中误隔离用户的构建产物与音乐缓存，见 README）。
    /// </summary>
    private List<string> ResolveDemoRoots(AppSettings settings)
    {
        if (!settings.AutoQuarantineOnlyInDemoDirs)
        {
            return new List<string>();
        }

        if (settings.ProtectedDemoDirectories.Count > 0)
        {
            return new List<string>(settings.ProtectedDemoDirectories);
        }

        // 默认受控目录：<数据目录>\demo
        return new List<string> { Path.Combine(Paths.Root, "demo") };
    }

    /// <summary>静态版本：供 <see cref="CreateDefault"/> 在构造实例前使用。</summary>
    private static List<string> ResolveDemoRoots(AppSettings settings, string dataRoot)
    {
        if (!settings.AutoQuarantineOnlyInDemoDirs)
        {
            return new List<string>();
        }

        if (settings.ProtectedDemoDirectories.Count > 0)
        {
            return new List<string>(settings.ProtectedDemoDirectories);
        }

        return new List<string> { Path.Combine(dataRoot, "demo") };
    }

    public void Dispose() => RealTime.Dispose();
}
