using System.Text.Json;
using System.Text.Json.Serialization;

namespace AvFramework.Core.Guard;

/// <summary>守护模式的一条事件记录（只保留最近若干条，用于周报与界面展示）。</summary>
public sealed class GuardEvent
{
    public DateTimeOffset Timestamp { get; set; }
    public string Kind { get; set; } = "";

    /// <summary>产生结论的引擎：Signature / Heuristic / Cloud。</summary>
    public string Engine { get; set; } = "";

    public string RuleName { get; set; } = "";

    /// <summary>只记录文件名，不记录完整路径（隐私）。</summary>
    public string FileName { get; set; } = "";

    /// <summary>Quarantined / AlertOnly / Scan / UsbArrived。</summary>
    public string Action { get; set; } = "";

    public string Display =>
        $"{Timestamp:MM-dd HH:mm} [{Engine}] {RuleName} · {FileName}" +
        (Action == "Quarantined" ? "（已隔离）" : "");
}

/// <summary>
/// 个人静默守护的累计统计。持久化为 guard-stats.json。
///
/// 设计目的：安静模式下不打扰用户，但需要周期性给一份"这周都发生了什么"的汇总，
/// 否则用户会觉得"它到底有没有在工作"。
/// </summary>
public sealed class GuardStats
{
    /// <summary>本统计周期的开始时间（周报会按这个时间算区间）。</summary>
    public DateTimeOffset PeriodStart { get; set; } = DateTimeOffset.Now;

    public int Scans { get; set; }
    public long FilesScanned { get; set; }
    public int UsbScans { get; set; }

    /// <summary>按引擎统计的威胁数。</summary>
    public Dictionary<string, int> ThreatsByEngine { get; set; } = new();

    /// <summary>已自动隔离的数量。</summary>
    public int Quarantined { get; set; }

    /// <summary>仅告警（未处置）的数量。</summary>
    public int AlertsOnly { get; set; }

    /// <summary>最近一次周报生成时间。</summary>
    public DateTimeOffset? LastDigestAt { get; set; }

    /// <summary>最近事件（上限 <see cref="MaxEvents"/> 条）。</summary>
    public List<GuardEvent> RecentEvents { get; set; } = new();

    public const int MaxEvents = 50;

    public int TotalThreats => ThreatsByEngine.Values.Sum();

    public void Reset(DateTimeOffset newPeriodStart)
    {
        PeriodStart = newPeriodStart;
        Scans = 0;
        FilesScanned = 0;
        UsbScans = 0;
        ThreatsByEngine = new Dictionary<string, int>();
        Quarantined = 0;
        AlertsOnly = 0;
        RecentEvents = new List<GuardEvent>();
    }

    public void TrimEvents()
    {
        if (RecentEvents.Count > MaxEvents)
        {
            RecentEvents = RecentEvents.TakeLast(MaxEvents).ToList();
        }
    }
}

/// <summary>周报内容（纯数据 + 文案，便于单测与界面复用）。</summary>
public sealed class GuardDigest
{
    public DateTimeOffset From { get; init; }
    public DateTimeOffset To { get; init; }
    public int Scans { get; init; }
    public long FilesScanned { get; init; }
    public int UsbScans { get; init; }
    public int TotalThreats { get; init; }
    public int Quarantined { get; init; }
    public int AlertsOnly { get; init; }
    public IReadOnlyList<GuardEvent> Events { get; init; } = Array.Empty<GuardEvent>();

    public string Title => "AV Framework · 本周安全报告";

    /// <summary>托盘气泡用的短文本（≤ 250 字符）。</summary>
    public string ShortText
    {
        get
        {
            var threats = TotalThreats == 0
                ? "没有发现威胁"
                : $"发现 {TotalThreats} 个威胁（已隔离 {Quarantined}、仅告警 {AlertsOnly}）";
            var text = $"{From:MM-dd} ~ {To:MM-dd}\n扫描 {Scans} 次 / {FilesScanned} 个文件\n{threats}" +
                       (UsbScans > 0 ? $"\nU 盘扫描 {UsbScans} 次" : "");
            return text.Length > 250 ? text[..250] : text;
        }
    }

    /// <summary>完整报告（命令行 / 界面用）。</summary>
    public string FullText
    {
        get
        {
            var lines = new List<string>
            {
                $"本周安全报告（{From:yyyy-MM-dd} ~ {To:yyyy-MM-dd}）",
                new string('-', 40),
                $"扫描次数：{Scans}",
                $"扫描文件：{FilesScanned}",
                $"U 盘扫描：{UsbScans}",
                $"发现威胁：{TotalThreats}（已隔离 {Quarantined}，仅告警 {AlertsOnly}）"
            };

            if (Events.Count > 0)
            {
                lines.Add(string.Empty);
                lines.Add("最近事件：");
                lines.AddRange(Events.TakeLast(10).Select(e => "  " + e.Display));
            }
            else
            {
                lines.Add(string.Empty);
                lines.Add("本周没有发现威胁。");
            }

            return string.Join(Environment.NewLine, lines);
        }
    }
}

/// <summary>
/// guard-stats.json 读写。写入使用"临时文件 + 覆盖移动"，损坏时回退为空统计，
/// 统计损坏不应影响防护本身。
/// </summary>
public sealed class GuardStatsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public string FilePath { get; }

    public GuardStatsStore(string filePath) => FilePath = filePath;

    public GuardStats Load()
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return new GuardStats();
            }

            var json = File.ReadAllText(FilePath);
            var stats = JsonSerializer.Deserialize<GuardStats>(json, JsonOptions) ?? new GuardStats();
            stats.ThreatsByEngine ??= new Dictionary<string, int>();
            stats.RecentEvents ??= new List<GuardEvent>();
            return stats;
        }
        catch
        {
            return new GuardStats();
        }
    }

    public void Save(GuardStats stats)
    {
        ArgumentNullException.ThrowIfNull(stats);
        try
        {
            var directory = Path.GetDirectoryName(FilePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var temp = FilePath + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(stats, JsonOptions));
            File.Move(temp, FilePath, overwrite: true);
        }
        catch
        {
            // 统计落盘失败不影响防护主流程。
        }
    }
}
