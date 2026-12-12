using System.Text.Json;
using System.Text.Json.Serialization;
using AvFramework.Core.Heuristics;
using AvFramework.Core.Notifications;

namespace AvFramework.Core.Settings;

/// <summary>开机自启方式。</summary>
public enum AutoStartMode
{
    /// <summary>不自动启动。</summary>
    Disabled,

    /// <summary>写入 HKCU\...\Run，跟随当前用户登录启动，无需管理员权限。</summary>
    CurrentUser,

    /// <summary>注册计划任务（最高权限），登录时启动；需要管理员权限才能写入。</summary>
    ScheduledTask
}

/// <summary>
/// 应用配置，持久化为 settings.json。全部字段都有安全默认值，
/// 配置文件损坏时回退到默认值而不是让程序启动失败。
/// </summary>
public sealed class AppSettings
{
    /// <summary>发现威胁后自动隔离（自动防护）。</summary>
    public bool AutoQuarantine { get; set; } = true;

    /// <summary>
    /// 自动隔离是否仅在“受控演示目录”内生效。
    ///
    /// 默认 <c>true</c>：只有监控目录位于受控目录（默认项目内的 demo 目录）内时才会自动隔离。
    /// 这是防止**演示特征库误伤真实文件**的关键保护——本项目内置的规则是演示标记，
    /// 对真实用户目录（下载、文档、缓存等）启用自动隔离是危险的。
    /// 只有在明确知道自己在做什么时，才应把它设为 false。
    /// </summary>
    public bool AutoQuarantineOnlyInDemoDirs { get; set; } = true;

    /// <summary>
    /// 受控演示目录白名单（绝对路径）。自动防护只在这些目录内自动隔离。
    /// </summary>
    public List<string> ProtectedDemoDirectories { get; set; } = new();

    /// <summary>开机自启方式。</summary>
    public AutoStartMode AutoStart { get; set; } = AutoStartMode.Disabled;

    /// <summary>启动时是否自动开启实时防护（含开机自启场景）。</summary>
    public bool StartRealTimeOnLaunch { get; set; }

    /// <summary>实时防护监控目录；为空时由界面填入默认目录。</summary>
    public List<string> RealTimePaths { get; set; } = new();

    /// <summary>同时进行的实时分析上限。</summary>
    public int MaxConcurrentAnalyzes { get; set; } = Math.Clamp(Environment.ProcessorCount / 2, 1, 4);

    // ---------------- 启发式评分 ----------------

    /// <summary>是否启用启发式评分引擎（近似 QVM 的可解释规则评分）。</summary>
    public bool HeuristicsEnabled { get; set; } = true;

    /// <summary>启发式灵敏度。</summary>
    public HeuristicSensitivity HeuristicSensitivity { get; set; } = HeuristicSensitivity.Balanced;

    /// <summary>启发式结论是否允许自动隔离。默认 false：统计型判断只告警。</summary>
    public bool AutoQuarantineHeuristics { get; set; }

    // ---------------- 云查杀 ----------------

    /// <summary>是否启用云查杀。默认关闭：会把文件哈希发送到外部服务，必须由用户显式开启。</summary>
    public bool CloudEnabled { get; set; }

    /// <summary>VirusTotal API Key（留空则不启用该服务商）。</summary>
    public string VirusTotalApiKey { get; set; } = "";

    /// <summary>MalwareBazaar（abuse.ch）Auth-Key（留空则不启用该服务商）。</summary>
    public string MalwareBazaarAuthKey { get; set; } = "";

    /// <summary>云端判定为恶意所需的最少判黑引擎数。</summary>
    public int CloudMinPositives { get; set; } = 3;

    /// <summary>云端共识判黑后是否允许自动隔离（需同时满足更高的引擎数阈值）。</summary>
    public bool CloudAutoQuarantine { get; set; } = true;

    // ---------------- 安静模式 ----------------

    /// <summary>通知打扰级别。</summary>
    public NotificationVerbosity NotificationVerbosity { get; set; } = NotificationVerbosity.Quiet;

    /// <summary>全屏游戏/演示时自动静音（告警延后）。</summary>
    public bool SuppressNotificationsFullScreen { get; set; } = true;

    /// <summary>每小时最多弹出的通知条数。</summary>
    public int MaxNotificationsPerHour { get; set; } = 4;

    // ---------------- 个人静默守护 ----------------

    /// <summary>
    /// 是否处于"个人静默守护"模式（由「一键开启」按预设写入，用于界面回显与状态判断）。
    /// 这个开关本身不改变行为，真正的行为由下面各个具体配置项决定。
    /// </summary>
    public bool PersonalGuardEnabled { get; set; }

    /// <summary>是否监控"下载"目录（个人守护预设会打开）。</summary>
    public bool MonitorDownloads { get; set; }

    /// <summary>是否监视 U 盘接入并自动扫描（只告警、不自动处置）。</summary>
    public bool MonitorUsb { get; set; } = true;

    /// <summary>安全周报的生成间隔（天）。默认 7 天。</summary>
    public int GuardDigestDays { get; set; } = 7;

    // ---------------- 更新检查 ----------------

    /// <summary>启动时自动检查 GitHub 是否有新版本（每天最多一次）。</summary>
    public bool AutoCheckUpdates { get; set; } = true;

    /// <summary>最近一次检查更新的时间。</summary>
    public DateTimeOffset? LastUpdateCheckAt { get; set; }

    public AppSettings Clone() => new()
    {
        AutoQuarantine = AutoQuarantine,
        AutoQuarantineOnlyInDemoDirs = AutoQuarantineOnlyInDemoDirs,
        ProtectedDemoDirectories = new List<string>(ProtectedDemoDirectories),
        AutoStart = AutoStart,
        StartRealTimeOnLaunch = StartRealTimeOnLaunch,
        RealTimePaths = new List<string>(RealTimePaths),
        MaxConcurrentAnalyzes = MaxConcurrentAnalyzes,
        HeuristicsEnabled = HeuristicsEnabled,
        HeuristicSensitivity = HeuristicSensitivity,
        AutoQuarantineHeuristics = AutoQuarantineHeuristics,
        CloudEnabled = CloudEnabled,
        VirusTotalApiKey = VirusTotalApiKey,
        MalwareBazaarAuthKey = MalwareBazaarAuthKey,
        CloudMinPositives = CloudMinPositives,
        CloudAutoQuarantine = CloudAutoQuarantine,
        NotificationVerbosity = NotificationVerbosity,
        SuppressNotificationsFullScreen = SuppressNotificationsFullScreen,
        MaxNotificationsPerHour = MaxNotificationsPerHour,
        PersonalGuardEnabled = PersonalGuardEnabled,
        MonitorDownloads = MonitorDownloads,
        MonitorUsb = MonitorUsb,
        GuardDigestDays = GuardDigestDays,
        AutoCheckUpdates = AutoCheckUpdates,
        LastUpdateCheckAt = LastUpdateCheckAt
    };

    public void Normalize()
    {
        MaxConcurrentAnalyzes = Math.Clamp(MaxConcurrentAnalyzes, 1, 64);
        CloudMinPositives = Math.Clamp(CloudMinPositives, 1, 60);
        MaxNotificationsPerHour = Math.Clamp(MaxNotificationsPerHour, 0, 240);
        GuardDigestDays = Math.Clamp(GuardDigestDays, 1, 90);
        VirusTotalApiKey = (VirusTotalApiKey ?? "").Trim();
        MalwareBazaarAuthKey = (MalwareBazaarAuthKey ?? "").Trim();
        if (!Enum.IsDefined(typeof(HeuristicSensitivity), HeuristicSensitivity))
        {
            HeuristicSensitivity = HeuristicSensitivity.Balanced;
        }

        if (!Enum.IsDefined(typeof(NotificationVerbosity), NotificationVerbosity))
        {
            NotificationVerbosity = NotificationVerbosity.Quiet;
        }

        RealTimePaths = (RealTimePaths ?? new List<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        ProtectedDemoDirectories = (ProtectedDemoDirectories ?? new List<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (!Enum.IsDefined(typeof(AutoStartMode), AutoStart))
        {
            AutoStart = AutoStartMode.Disabled;
        }
    }
}

/// <summary>
/// settings.json 读写。写入使用“临时文件 + 覆盖移动”，避免写到一半断电损坏配置。
/// </summary>
public sealed class AppSettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public string FilePath { get; }

    public AppSettingsStore(string filePath)
    {
        FilePath = filePath;
    }

    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return new AppSettings();
            }

            var json = File.ReadAllText(FilePath);
            var settings = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions) ?? new AppSettings();
            settings.Normalize();
            return settings;
        }
        catch
        {
            // 配置损坏不应阻止程序启动，退回默认值。
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.Normalize();

        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(settings, JsonOptions));
        File.Move(tmp, FilePath, overwrite: true);
    }
}
