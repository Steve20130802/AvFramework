using AvFramework.Core.Analysis;
using AvFramework.Core.Cloud;
using AvFramework.Core.Guard;
using AvFramework.Core.Heuristics;
using AvFramework.Core.Logging;
using AvFramework.Core.Models;
using AvFramework.Core.Notifications;
using AvFramework.Core.Quarantine;
using AvFramework.Core.RealTime;
using AvFramework.Core.Scanning;
using AvFramework.Core.Settings;
using AvFramework.Core.Signatures;
using AvFramework.Core.Updates;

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

    /// <summary>个人静默守护的统计与周报服务。</summary>
    public GuardService Guard { get; }

    /// <summary>U 盘接入监视（只检测、只通知，处置由上层决定）。</summary>
    public UsbDriveWatcher Usb { get; }

    /// <summary>U 盘扫描完成（仅告警，不自动隔离）。</summary>
    public event EventHandler<UsbScanCompletedEventArgs>? UsbScanCompleted;

    /// <summary>资源管理器右键菜单集成。</summary>
    public ShellIntegration Shell { get; }

    /// <summary>单文件深度分析（类型识别 + 特征库 + 启发式 + 可选云端）。</summary>
    public FileAnalysisService Analysis { get; }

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
        HttpClient cloudHttp,
        GuardService guard,
        UsbDriveWatcher usb,
        ShellIntegration shell,
        FileAnalysisService analysis)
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
        Guard = guard;
        Usb = usb;
        Shell = shell;
        Analysis = analysis;

        if (Settings.MonitorUsb)
        {
            Usb.DriveArrived += OnUsbDriveArrived;
            Usb.Start();
        }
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

        // 个人静默守护：统计 + 周报 + U 盘监视。
        var guard = new GuardService(
            new GuardStatsStore(Path.Combine(paths.Root, "guard-stats.json")),
            TimeSpan.FromDays(settings.GuardDigestDays));
        var usb = new UsbDriveWatcher();
        var shell = new ShellIntegration();
        var analysis = new FileAnalysisService(signatures, heuristicOptions, cloud);

        logger.Log(LogCategory.System, "INFO",
            $"服务初始化完成：数据目录 {paths.Root}，特征规则 {signatures.Rules.Count} 条，" +
            $"启发式={settings.HeuristicsEnabled}({settings.HeuristicSensitivity})，" +
            $"云查杀={settings.CloudEnabled}({cloud.Providers.Count} 个服务商)，" +
            $"通知={settings.NotificationVerbosity}，" +
            $"U 盘监视={settings.MonitorUsb}，个人守护={settings.PersonalGuardEnabled}，" +
            $"自动隔离={realTimeSettings.AutoQuarantine}，实时并发上限={realTimeSettings.MaxConcurrentAnalyzes}");

        return new AvFrameworkServices(
            paths, settingsStore, settings, signatures, logger, quarantine, scanner, realTime,
            autoStart ?? new AutoStartManager(),
            heuristicOptions, heuristics,
            cloudOptions, cloud,
            notificationOptions, notifications,
            analyzers, cloudHttp,
            guard, usb, shell, analysis);
    }

    /// <summary>当前程序版本（用于更新检查）。</summary>
    public Version CurrentVersion =>
        System.Reflection.Assembly.GetEntryAssembly()?.GetName().Version ?? new Version(0, 0, 0);

    /// <summary>把文件加入白名单（误报放行）。</summary>
    public bool WhitelistPath(string filePath, string reason = "用户误报放行")
    {
        var database = Signatures.Database;
        if (database is null || string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        database.AddWhitelist(filePath, reason);
        Logger.Log(LogCategory.System, "INFO", "已加入白名单（误报放行）：" + filePath);
        return true;
    }

    /// <summary>
    /// 检查 GitHub Releases 是否有新版本。
    /// force=false 时 24 小时内不重复检查（避免每次启动都发请求）。
    /// </summary>
    public async Task<UpdateCheckResult> CheckForUpdatesAsync(
        bool force = true,
        CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.Now;
        if (!force && Settings.LastUpdateCheckAt is { } last && (now - last).TotalHours < 24)
        {
            return new UpdateCheckResult
            {
                Ok = true,
                HasUpdate = false,
                CurrentVersion = CurrentVersion.ToString(3),
                Message = "最近 24 小时内已检查过"
            };
        }

        var checker = new UpdateChecker(_cloudHttp, CurrentVersion);
        var result = await checker.CheckAsync(cancellationToken).ConfigureAwait(false);
        if (result.Ok)
        {
            Settings.LastUpdateCheckAt = now;
            try
            {
                SettingsStore.Save(Settings);
            }
            catch
            {
                // 记录检查时间失败不影响更新提示。
            }

            Logger.Log(LogCategory.System, "INFO", "更新检查：" + result.Message);
        }

        return result;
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

        // U 盘监视按配置启停（启动时会先把当前已插着的盘记为已知，不会误报"新插入"）。
        if (Settings.MonitorUsb)
        {
            Usb.Start();
        }
        else
        {
            Usb.Stop();
        }
    }

    /// <summary>
    /// 一键应用"个人静默守护"预设：这就是"360 的强 + 火绒的静"里，个人能做到的那一半。
    ///
    /// 关键取舍：
    /// - 自动隔离在真实目录生效，但**只对高置信结论**（签名命中、云端多引擎共识）处置；
    ///   启发式结论永远是"只告警"（`AutoQuarantineAllowed=false`），不会因为评分动了你的文件。
    /// - 通知改为静默，只保留每周一次的安全报告——这是唯一允许的打扰。
    /// - 同时打开"下载目录监控"和"U 盘接入扫描"。
    /// </summary>
    public void ApplyPersonalGuardPreset()
    {
        var settings = Settings;
        settings.PersonalGuardEnabled = true;

        // 防护
        settings.AutoQuarantine = true;
        settings.AutoQuarantineOnlyInDemoDirs = false;
        settings.StartRealTimeOnLaunch = true;
        settings.MonitorDownloads = true;
        settings.MonitorUsb = true;

        // 引擎：启发式开，但只告警
        settings.HeuristicsEnabled = true;
        settings.HeuristicSensitivity = HeuristicSensitivity.Balanced;
        settings.AutoQuarantineHeuristics = false;

        // 安静：完全静默，只留周报
        settings.NotificationVerbosity = NotificationVerbosity.Silent;
        settings.SuppressNotificationsFullScreen = true;
        settings.MaxNotificationsPerHour = 1;
        settings.GuardDigestDays = settings.GuardDigestDays <= 0 ? 7 : settings.GuardDigestDays;

        settings.RealTimePaths = GetGuardMonitorPaths();
        SaveSettings();
    }

    /// <summary>是否处于个人守护预设（用于界面回显）。</summary>
    public bool PersonalGuardEnabled => Settings.PersonalGuardEnabled;

    /// <summary>个人守护默认监控目录：下载目录（如存在）+ 已配置的有效目录。</summary>
    public List<string> GetGuardMonitorPaths()
    {
        var paths = new List<string>();
        try
        {
            var downloads = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            if (Directory.Exists(downloads))
            {
                paths.Add(downloads);
            }
        }
        catch
        {
            // 取不到用户目录时退化为空列表。
        }

        foreach (var existing in Settings.RealTimePaths)
        {
            if (!string.IsNullOrWhiteSpace(existing) && Directory.Exists(existing) &&
                !paths.Contains(existing, StringComparer.OrdinalIgnoreCase))
            {
                paths.Add(existing);
            }
        }

        return paths;
    }

    /// <summary>
    /// 拉取 MalwareBazaar 最近的恶意样本哈希（只取哈希，不下载样本文件）。
    /// 需要先在「增强防护 → 云查杀」里配置 abuse.ch Auth-Key。
    /// </summary>
    public Task<MalwareHashFeedResult> FetchMalwareHashFeedAsync(
        int limit = MalwareHashFeedImporter.MaxBatchSize,
        CancellationToken cancellationToken = default)
    {
        var importer = new MalwareHashFeedImporter(_cloudHttp, Settings.MalwareBazaarAuthKey);
        return importer.FetchRecentAsync(limit, cancellationToken);
    }

    /// <summary>
    /// 拉取并导入恶意哈希库（SHA-256 精确匹配规则，置信度最高的一层）。
    /// </summary>
    public async Task<SignatureImportSummary> ImportMalwareHashFeedAsync(
        int limit = MalwareHashFeedImporter.MaxBatchSize,
        CancellationToken cancellationToken = default)
    {
        var feed = await FetchMalwareHashFeedAsync(limit, cancellationToken).ConfigureAwait(false);
        if (!feed.Ok)
        {
            return new SignatureImportSummary { Ok = false, Message = feed.Message };
        }

        var database = Signatures.Database;
        if (database is null)
        {
            return new SignatureImportSummary { Ok = false, Message = "当前特征库实现不支持入库" };
        }

        var result = database.ImportRules(feed.Rules, "MalwareBazaar");
        Logger.Log(LogCategory.Cloud, "INFO",
            $"已导入恶意哈希库：拉取 {feed.Samples.Count} 条，新增/更新 {result.Added} 条，拒绝 {result.Rejected} 条");
        return new SignatureImportSummary
        {
            Ok = true,
            Message = $"拉取 {feed.Samples.Count} 条，导入 {result.Added} 条，拒绝 {result.Rejected} 条",
            Fetched = feed.Samples.Count,
            Added = result.Added,
            Rejected = result.Rejected
        };
    }

    /// <summary>U 盘接入处理：记录事件 → 扫描 → 记录统计与日志，全程只告警、不自动处置。</summary>
    private async void OnUsbDriveArrived(object? sender, UsbDriveEventArgs e)
    {
        try
        {
            Logger.Log(LogCategory.System, "INFO", $"检测到可移动磁盘：{e.DisplayName}");
            Guard.RecordEvent(new GuardEvent
            {
                Timestamp = DateTimeOffset.Now,
                Kind = "Usb",
                Engine = "",
                RuleName = "U 盘接入",
                FileName = e.DisplayName,
                Action = "UsbArrived"
            });

            var result = await Scanner.ScanAsync(new ScanRequest
            {
                Kind = ScanTargetKind.Directory,
                Paths = new List<string> { e.RootPath },
                ThreadCount = 2,
                MaxFileSizeBytes = 32L * 1024 * 1024
            }).ConfigureAwait(false);

            // U 盘上的文件可能是用户自己的资料：一律只告警，不自动隔离。
            foreach (var detection in result.Detections)
            {
                Guard.RecordThreat(detection, quarantined: false);
            }

            Guard.RecordUsbScan(result.FilesScanned, result.Detections.Count);
            Logger.Log(LogCategory.Scan, result.Detections.Count > 0 ? "WARN" : "INFO",
                $"U 盘扫描完成：{e.RootPath}，文件 {result.FilesScanned}，威胁 {result.Detections.Count}" +
                (result.Detections.Count > 0 ? "（仅告警，未自动处置）" : ""));

            UsbScanCompleted?.Invoke(this, new UsbScanCompletedEventArgs
            {
                RootPath = e.RootPath,
                DisplayName = e.DisplayName,
                FilesScanned = result.FilesScanned,
                Threats = result.Detections
            });
        }
        catch (Exception ex)
        {
            Logger.Log(LogCategory.System, "ERROR", $"U 盘扫描失败：{ex.Message}");
        }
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
        Usb.DriveArrived -= OnUsbDriveArrived;
        Usb.Dispose();
        Guard.Dispose();
        Cloud.Dispose();
        _cloudHttp.Dispose();
    }
}
