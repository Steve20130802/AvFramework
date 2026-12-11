using AvFramework.Core.Models;

namespace AvFramework.Core.Notifications;

/// <summary>通知打扰级别。</summary>
public enum NotificationVerbosity
{
    /// <summary>静默：不发生任何弹窗，只在界面列表与日志里留痕。</summary>
    Silent,

    /// <summary>安静（默认）：多条告警合并成一条摘要，每小时有上限，全屏/演示时自动不打扰。</summary>
    Quiet,

    /// <summary>普通：高危威胁立即提示，其余合并。</summary>
    Normal,

    /// <summary>详细：逐条立即提示，不受每小时上限约束（适合排障）。</summary>
    Verbose
}

/// <summary>通知策略参数。</summary>
public sealed class NotificationOptions
{
    public NotificationVerbosity Verbosity { get; set; } = NotificationVerbosity.Quiet;

    /// <summary>全屏游戏/播放/演示时自动静音（把告警延后到退出全屏后）。</summary>
    public bool SuppressWhenFullScreen { get; set; } = true;

    /// <summary>每小时最多弹出多少条通知（<see cref="NotificationVerbosity.Verbose"/> 不受限）。</summary>
    public int MaxNotificationsPerHour { get; set; } = 4;

    /// <summary>合并窗口（毫秒）：窗口内的告警攒成一条摘要一起弹。</summary>
    public int CoalesceWindowMs { get; set; } = 8000;

    /// <summary>低于该级别的检测不提示（仍会进入列表与日志）。</summary>
    public ThreatSeverity MinSeverity { get; set; } = ThreatSeverity.Low;

    public NotificationOptions Clone() => new()
    {
        Verbosity = Verbosity,
        SuppressWhenFullScreen = SuppressWhenFullScreen,
        MaxNotificationsPerHour = MaxNotificationsPerHour,
        CoalesceWindowMs = CoalesceWindowMs,
        MinSeverity = MinSeverity
    };

    public void Normalize()
    {
        if (!Enum.IsDefined(typeof(NotificationVerbosity), Verbosity))
        {
            Verbosity = NotificationVerbosity.Quiet;
        }

        if (!Enum.IsDefined(typeof(ThreatSeverity), MinSeverity))
        {
            MinSeverity = ThreatSeverity.Low;
        }

        MaxNotificationsPerHour = Math.Clamp(MaxNotificationsPerHour, 0, 240);
        CoalesceWindowMs = Math.Clamp(CoalesceWindowMs, 0, 10 * 60 * 1000);
    }
}

/// <summary>对一次检测的打扰决策（用于日志与界面状态，也便于测试）。</summary>
public sealed class NotificationDecision
{
    public bool ShouldNotifyNow { get; init; }
    public string Reason { get; init; } = "";

    /// <summary>需要立即显示的内容；为 null 表示本条已并入摘要或未提示。</summary>
    public NotificationBatch? Batch { get; init; }

    public static NotificationDecision Now(string reason) => new() { ShouldNotifyNow = true, Reason = reason };
    public static NotificationDecision Later(string reason) => new() { ShouldNotifyNow = false, Reason = reason };
}

/// <summary>一次实际弹出的通知内容（可能是单条，也可能是合并摘要）。</summary>
public sealed class NotificationBatch
{
    public IReadOnlyList<Detection> Items { get; init; } = Array.Empty<Detection>();

    /// <summary>本批之前因限频/免打扰被压掉的条数。</summary>
    public int SuppressedBefore { get; init; }

    public bool Immediate { get; init; }

    public int Count => Items.Count + SuppressedBefore;

    public Detection? Worst => Items
        .OrderByDescending(i => i.Severity)
        .ThenByDescending(i => i.RiskScore ?? 0)
        .FirstOrDefault();

    public string Title
    {
        get
        {
            if (Items.Count == 0)
            {
                return "AV Framework";
            }

            if (Count == 1)
            {
                var item = Items[0];
                // 只描述"发现了什么"，不断言"已经处置"——是否隔离由实时防护与策略决定，
                // 通知层没有这个信息，写"已处置"会误导用户。
                return item.Severity >= ThreatSeverity.High
                    ? "AV Framework · 发现高危威胁"
                    : "AV Framework · 发现威胁";
            }

            return $"AV Framework · 已合并 {Count} 条告警";
        }
    }

    public string Text
    {
        get
        {
            if (Items.Count == 0)
            {
                return "";
            }

            if (Count == 1)
            {
                var item = Items[0];
                var action = item.AutoQuarantineAllowed ? "" : "（未自动处置，请复核）";
                return $"{item.RuleName}\n{item.FileName}{action}";
            }

            var lines = Items
                .OrderByDescending(i => i.Severity)
                .Take(3)
                .Select(i => $"· {i.RuleName}（{i.FileName}）")
                .ToList();

            if (SuppressedBefore > 0)
            {
                lines.Add($"· 另有 {SuppressedBefore} 条已合并");
            }

            return string.Join("\n", lines);
        }
    }
}
