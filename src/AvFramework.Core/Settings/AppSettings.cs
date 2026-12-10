using System.Text.Json;
using System.Text.Json.Serialization;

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

    public AppSettings Clone() => new()
    {
        AutoQuarantine = AutoQuarantine,
        AutoQuarantineOnlyInDemoDirs = AutoQuarantineOnlyInDemoDirs,
        ProtectedDemoDirectories = new List<string>(ProtectedDemoDirectories),
        AutoStart = AutoStart,
        StartRealTimeOnLaunch = StartRealTimeOnLaunch,
        RealTimePaths = new List<string>(RealTimePaths),
        MaxConcurrentAnalyzes = MaxConcurrentAnalyzes
    };

    public void Normalize()
    {
        MaxConcurrentAnalyzes = Math.Clamp(MaxConcurrentAnalyzes, 1, 64);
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
