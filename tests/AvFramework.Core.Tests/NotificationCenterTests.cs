using Xunit;
using AvFramework.Core.Models;
using AvFramework.Core.Notifications;

namespace AvFramework.Core.Tests;

/// <summary>
/// 通知策略（安静模式）测试。
///
/// 这类逻辑的 bug 表现为"该报的不报 / 不该弹的弹了"，两者都很难在人工测试里发现，
/// 因此这里用注入的时钟与固定焦点状态把所有分支固定下来。
/// </summary>
public sealed class NotificationCenterTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Silent_NeverNotifies_ButCountsSuppressed()
    {
        var center = Create(NotificationVerbosity.Silent, new StaticFocusStateProvider());

        var decision = center.Decide(Detection(ThreatSeverity.Critical), T0);

        Assert.False(decision.ShouldNotifyNow);
        Assert.Null(decision.Batch);
        Assert.True(center.SuppressedTotal > 0);
        Assert.Null(center.TryTakeDue(T0.AddMinutes(1)));
    }

    [Fact]
    public void Quiet_CoalescesWithinWindow_ThenEmitsOneBatch()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider(), coalesceMs: 5000);

        var first = center.Decide(Detection(ThreatSeverity.Medium, "a.exe"), T0);
        var second = center.Decide(Detection(ThreatSeverity.High, "b.exe"), T0.AddSeconds(1));

        Assert.False(first.ShouldNotifyNow);
        Assert.False(second.ShouldNotifyNow);
        Assert.Equal(2, center.PendingCount);

        // 合并窗口未到：不弹。
        Assert.Null(center.TryTakeDue(T0.AddSeconds(2)));

        // 窗口到期：弹一条摘要，包含两条。
        var batch = center.TryTakeDue(T0.AddSeconds(6));
        Assert.NotNull(batch);
        Assert.Equal(2, batch!.Items.Count);
        Assert.False(batch.Immediate);
        Assert.Contains("已合并", batch.Title);
        Assert.Equal(0, center.PendingCount);

        // 已经取走，不重复弹。
        Assert.Null(center.TryTakeDue(T0.AddSeconds(30)));
    }

    [Fact]
    public void DoNotDisturb_DefersThenDelivers()
    {
        var focus = new StaticFocusStateProvider { DoNotDisturb = true };
        var center = Create(NotificationVerbosity.Quiet, focus, coalesceMs: 0);

        var decision = center.Decide(Detection(ThreatSeverity.High), T0);
        Assert.False(decision.ShouldNotifyNow);
        Assert.Contains("全屏", decision.Reason);

        // 全屏期间：攒着不弹。
        Assert.Null(center.TryTakeDue(T0.AddSeconds(5)));
        Assert.Equal(1, center.PendingCount);

        // 退出全屏：延后的告警补发。
        focus.DoNotDisturb = false;
        var batch = center.TryTakeDue(T0.AddSeconds(6));
        Assert.NotNull(batch);
        Assert.Single(batch!.Items);
    }

    [Fact]
    public void HourlyBudget_CapsNotifications_AndFoldsOverflow()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider(),
            coalesceMs: 0, maxPerHour: 1);

        center.Decide(Detection(ThreatSeverity.High, "a.exe"), T0);
        Assert.NotNull(center.TryTakeDue(T0));
        Assert.Equal(1, center.EmittedTotal);

        center.Decide(Detection(ThreatSeverity.High, "b.exe"), T0.AddMinutes(1));
        Assert.Null(center.TryTakeDue(T0.AddMinutes(2))); // 预算用尽

        // 一小时后预算恢复。
        var batch = center.TryTakeDue(T0.AddHours(2));
        Assert.NotNull(batch);
        Assert.Equal(2, center.EmittedTotal);
    }

    [Fact]
    public void Normal_HighSeverityNotifiesImmediately()
    {
        var center = Create(NotificationVerbosity.Normal, new StaticFocusStateProvider());

        var decision = center.Decide(Detection(ThreatSeverity.High), T0);

        Assert.True(decision.ShouldNotifyNow);
        Assert.NotNull(decision.Batch);
        Assert.True(decision.Batch!.Immediate);
    }

    [Fact]
    public void Normal_MediumSeverityIsCoalesced()
    {
        var center = Create(NotificationVerbosity.Normal, new StaticFocusStateProvider(), coalesceMs: 0);

        var decision = center.Decide(Detection(ThreatSeverity.Medium), T0);

        Assert.False(decision.ShouldNotifyNow);
        Assert.Equal(1, center.PendingCount);
    }

    [Fact]
    public void Verbose_NotifiesEveryTime_IgnoringBudget()
    {
        var center = Create(NotificationVerbosity.Verbose, new StaticFocusStateProvider(), maxPerHour: 0);

        for (var i = 0; i < 5; i++)
        {
            var decision = center.Decide(Detection(ThreatSeverity.Low, "f" + i + ".exe"), T0.AddSeconds(i));
            Assert.True(decision.ShouldNotifyNow);
        }
    }

    [Fact]
    public void BelowMinimumSeverity_IsSuppressed()
    {
        var center = Create(NotificationVerbosity.Normal, new StaticFocusStateProvider());
        center.Options.MinSeverity = ThreatSeverity.High;

        var decision = center.Decide(Detection(ThreatSeverity.Low), T0);

        Assert.False(decision.ShouldNotifyNow);
        Assert.Contains("低于最低提示级别", decision.Reason);
    }

    [Fact]
    public void SameFileAndRule_IsDeduplicatedInPending()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider(), coalesceMs: 0);

        center.Decide(Detection(ThreatSeverity.Medium, "same.exe"), T0);
        center.Decide(Detection(ThreatSeverity.Medium, "same.exe"), T0.AddSeconds(1));

        Assert.Equal(1, center.PendingCount);
    }

    [Fact]
    public void PendingQueueIsBounded()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider(), coalesceMs: 60_000);

        for (var i = 0; i < NotificationCenter.MaxPending + 50; i++)
        {
            center.Decide(Detection(ThreatSeverity.Medium, "f" + i + ".exe"), T0);
        }

        Assert.Equal(NotificationCenter.MaxPending, center.PendingCount);
        Assert.True(center.SuppressedTotal >= 50);
    }

    [Fact]
    public void SingleItemBatch_UsesReadableTitleAndShowsFileName()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider(), coalesceMs: 0);
        center.Decide(Detection(ThreatSeverity.High, "evil.exe"), T0);

        var batch = center.TryTakeDue(T0);

        Assert.NotNull(batch);
        Assert.Contains("威胁", batch!.Title);
        Assert.Contains("evil.exe", batch.Text);
    }

    [Fact]
    public void Reset_ClearsState()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider(), coalesceMs: 0);
        center.Decide(Detection(ThreatSeverity.High), T0);

        center.Reset();

        Assert.Equal(0, center.PendingCount);
        Assert.Equal(0, center.SuppressedTotal);
        Assert.Equal(0, center.EmittedTotal);
    }

    [Fact]
    public void DescribeState_MentionsLevelAndCounts()
    {
        var center = Create(NotificationVerbosity.Quiet, new StaticFocusStateProvider());
        center.Decide(Detection(ThreatSeverity.Medium), T0);

        var text = center.DescribeState();

        Assert.Contains("打扰级别", text);
        Assert.Contains("待合并 1 条", text);
    }

    // ---------------- 辅助 ----------------

    private static NotificationCenter Create(
        NotificationVerbosity verbosity,
        IFocusStateProvider focus,
        int coalesceMs = 8000,
        int maxPerHour = 4)
    {
        var options = new NotificationOptions
        {
            Verbosity = verbosity,
            CoalesceWindowMs = coalesceMs,
            MaxNotificationsPerHour = maxPerHour,
            SuppressWhenFullScreen = true
        };
        return new NotificationCenter(options, focus, () => T0);
    }

    private static Detection Detection(ThreatSeverity severity, string file = "demo.exe", string rule = "DEMO-1") => new()
    {
        FilePath = Path.Combine(@"C:\demo\", file),
        RuleId = rule,
        RuleName = "演示规则",
        Severity = severity,
        Engine = "Signature"
    };
}
