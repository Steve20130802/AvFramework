using AvFramework.Core.Cloud;
using AvFramework.Core.Heuristics;
using AvFramework.Core.Logging;
using AvFramework.Core.Models;
using AvFramework.Core.Notifications;
using AvFramework.Core.Quarantine;
using AvFramework.Core.RealTime;
using AvFramework.Core.Scanning;
using AvFramework.Core.Settings;
using AvFramework.Core.Signatures;

namespace AvFramework.Core;

/// <summary>
/// 默认服务装配：把配置、特征库、日志、隔离区、扫描引擎、实时防护、开机自启，
/// 以及启发式 / 云查杀 / 通知策略串起来。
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

    /// <summary>启发式评分引擎参数（界面修改后立即生效）。</summary>
    public HeuristicOptions HeuristicOptions { get; }

    public HeuristicAnalyzer Heuristics { get; }

    /// <summary>云查杀参数（界面修改后立即生效）。</summary>
    public CloudConsensusOptions CloudOptions { get; }

    public CloudReputationService Cloud { get; }

    /// <summary>通知策略参数（界面修改后立即生效）。</summary>
    public NotificationOptions NotificationOptions { get; }

    public NotificationCenter Notifications { get; }

    /// <summary>扫描与实时防护共用的分析器链：签名 → 启发式 → 云。</summary>
    public IReadOnlyList<IFileAnalyzer> Analyzers { get; }

    /// <summary>获取开机自启管理器（仅 Windows 有意义）。</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public AutoStartManager AutoStart { get; }

    private readonly HttpClient _cloudHttp;

    private AvFrameworkServices(
        AvFrameworkPaths paths,
        AppSettingsStore settingsStore,
        AppSettings settings,
        ISignatureStore signatures,
        IAppLogger logger,
        IQuarantineService quarantine,
        IScanEngine scanner,
        IRealTimeProtection realTime,
        AutoStartManager autoStart,
        HeuristicOptions heuristicOptions,
        HeuristicAnalyzer heuristics,
        CloudConsensusOptions cloudOptions,
        CloudReputationService cloud,
        NotificationOptions notificationOptions,
        NotificationCenter notifications,
        IReadOnlyList<IFileAnalyzer> analyzers,
        HttpClient cloudHttp)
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
        HeuristicOptions = heuristicOptions;
        Heuristics = heuristics;
        CloudOptions = cloudOptions;
        Cloud = cloud;
        NotificationOptions = notificationOptions;
        Notifications = notifications;
        Analyzers = analyzers;
        _cloudHttp = cloudHttp;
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

        // ---------------- 分析器链 ----------------
        var heuristicOptions = new HeuristicOptions
        {
            Enabled = settings.HeuristicsEnabled,
            Sensitivity = settings.HeuristicSensitivity,
            AllowAutoQuarantine = settings.AutoQuarantineHeuristics
        };
        heuristicOptions.Normalize();
        var heuristics = new HeuristicAnalyzer(heuristicOptions);

        var cloudOptions = new CloudConsensusOptions
        {
            Enabled = settings.CloudEnabled,
            MinPositives = settings.CloudMinPositives,
            AllowAutoQuarantine = settings.CloudAutoQuarantine
        };
        cloudOptions.Normalize();

        var cloudCache = new CloudCacheStore(
            Path.Combine(paths.Root, "cloud-cache.json"),
            cloudOptions.MaxCacheEntries);
        cloudCache.Load();

        var cloudHttp = new HttpClient { Timeout = TimeSpan.FromSeconds(cloudOptions.TimeoutSeconds + 4) };
        var cloud = new CloudReputationService(
            CreateCloudProviders(cloudHttp, settings), cloudCache, cloudOptions, logger);
        var cloudAnalyzer = new CloudFileAnalyzer(cloud);

        var analyzers = new IFileAnalyzer[]
        {
            new SignatureFileAnalyzer(signatures),
            heuristics,
            cloudAnalyzer
        };

        var quarantine = new QuarantineService(paths.QuarantineDirectory, logger);
        var scanner = new ScanEngine(analyzers, logger, signatures.Database);
        var realTime = new FileSystemWatcherRealTimeProtection(analyzers, quarantine, logger, realTimeSettings);

        var notificationOptions = new NotificationOptions
        {
            Verbosity = settings.NotificationVerbosity,
            SuppressWhenFullScreen = settings.SuppressNotificationsFullScreen,
            MaxNotificationsPerHour = settings.MaxNotificationsPerHour
        };
        notificationOptions.Normalize();
        var notifications = new NotificationCenter(notificationOptions);

        logger.Log(LogCategory.System, "INFO",
            $"服务初始化完成：数据目录 {paths.Root}，特征规则 {signatures.Rules.Count} 条，" +
            $"启发式={settings.HeuristicsEnabled}({settings.HeuristicSensitivity})，" +
            $"云查杀={settings.CloudEnabled}({cloud.Providers.Count} 个服务商)，" +
            $"通知={settings.NotificationVerbosity}，" +
            $"自动隔离={realTimeSettings.AutoQuarantine}，实时并发上限={realTimeSettings.MaxConcurrentAnalyzes}");

        return new AvFrameworkServices(
            paths, settingsStore, settings, signatures, logger, quarantine, scanner, realTime,
            autoStart ?? new AutoStartManager(),
            heuristicOptions, heuristics,
            cloudOptions, cloud,
            notificationOptions, notifications,
            analyzers, cloudHttp);
    }

    /// <summary>按当前 Key 组装云端服务商列表（Key 为空的服务商不启用）。</summary>
    private static List<ICloudReputationProvider> CreateCloudProviders(HttpClient http, AppSettings settings)
    {
        var providers = new List<ICloudReputationProvider>();
        if (!string.IsNullOrWhiteSpace(settings.VirusTotalApiKey))
        {
            providers.Add(new VirusTotalProvider(http, settings.VirusTotalApiKey));
        }

        if (!string.IsNullOrWhiteSpace(settings.MalwareBazaarAuthKey))
        {
            providers.Add(new MalwareBazaarProvider(http, settings.MalwareBazaarAuthKey));
        }

        return providers;
    }

    /// <summary>持久化当前配置，并把运行期参数同步到各引擎。</summary>
    public void SaveSettings()
    {
        SettingsStore.Save(Settings);
        ApplySettings();
    }

    /// <summary>
    /// 把 <see cref="Settings"/> 里的参数推给运行中的各引擎。
    /// 参数对象是共享引用，因此界面改完立即生效，无需重启程序。
    /// </summary>
    public void ApplySettings()
    {
        HeuristicOptions.Enabled = Settings.HeuristicsEnabled;
        HeuristicOptions.Sensitivity = Settings.HeuristicSensitivity;
        HeuristicOptions.AllowAutoQuarantine = Settings.AutoQuarantineHeuristics;
        HeuristicOptions.Normalize();

        CloudOptions.Enabled = Settings.CloudEnabled;
        CloudOptions.MinPositives = Settings.CloudMinPositives;
        CloudOptions.AllowAutoQuarantine = Settings.CloudAutoQuarantine;
        CloudOptions.Normalize();
        Cloud.UpdateProviders(CreateCloudProviders(_cloudHttp, Settings));

        NotificationOptions.Verbosity = Settings.NotificationVerbosity;
        NotificationOptions.SuppressWhenFullScreen = Settings.SuppressNotificationsFullScreen;
        NotificationOptions.MaxNotificationsPerHour = Settings.MaxNotificationsPerHour;
        NotificationOptions.Normalize();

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

    public void Dispose()
    {
        RealTime.Dispose();
        Cloud.Dispose();
        _cloudHttp.Dispose();
    }
}
