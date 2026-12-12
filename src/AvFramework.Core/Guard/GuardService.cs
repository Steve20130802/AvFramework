using AvFramework.Core.Models;

namespace AvFramework.Core.Guard;

/// <summary>
/// 个人静默守护的统计与周报服务。
///
/// 定位：安静模式下**不打扰**用户，但必须能回答"它到底有没有在工作"。
/// 因此这里累计扫描/威胁/隔离数据，并按周期产出一份汇总（默认 7 天一次）。
///
/// 线程安全：实时防护、U 盘监控、界面扫描会从不同线程调用，全部加锁；
/// 落盘失败不影响防护（统计是附属能力）。
/// </summary>
public sealed class GuardService : IDisposable
{
    private readonly GuardStatsStore _store;
    private readonly TimeSpan _digestInterval;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _gate = new();

    private GuardStats _stats;
    private bool _dirty;

    public GuardService(
        GuardStatsStore store,
        TimeSpan? digestInterval = null,
        Func<DateTimeOffset>? clock = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _digestInterval = digestInterval ?? TimeSpan.FromDays(7);
        if (_digestInterval <= TimeSpan.Zero)
        {
            _digestInterval = TimeSpan.FromDays(7);
        }

        _clock = clock ?? (() => DateTimeOffset.Now);

        // 首次运行（还没有统计文件）时，周期起点用注入的时钟，
        // 否则会落到 GuardStats 默认的 DateTimeOffset.Now 上，导致测试与自定义时钟下永远不到期。
        var hadStatsFile = File.Exists(_store.FilePath);
        _stats = _store.Load();
        if (!hadStatsFile)
        {
            _stats.PeriodStart = _clock();
        }
    }

    /// <summary>当前周期开始时间。</summary>
    public DateTimeOffset PeriodStart
    {
        get
        {
            lock (_gate)
            {
                return _stats.PeriodStart;
            }
        }
    }

    /// <summary>记录一次扫描（普通目录/全盘）。威胁数由 <see cref="RecordThreat"/> 逐条累计。</summary>
    public void RecordScan(int filesScanned, long bytesScanned = 0)
    {
        lock (_gate)
        {
            _stats.Scans++;
            _stats.FilesScanned += Math.Max(0, filesScanned);
            _dirty = true;
        }

        FlushIfNeeded();
    }

    /// <summary>记录一次 U 盘接入扫描。</summary>
    public void RecordUsbScan(int filesScanned, int threats)
    {
        lock (_gate)
        {
            _stats.UsbScans++;
            _stats.FilesScanned += Math.Max(0, filesScanned);
            _dirty = true;
        }

        FlushIfNeeded();
    }

    /// <summary>记录一条威胁结论（来自签名/启发式/云端任一引擎）。</summary>
    public void RecordThreat(Detection detection, bool quarantined)
    {
        ArgumentNullException.ThrowIfNull(detection);

        var engine = string.IsNullOrWhiteSpace(detection.Engine) ? "Signature" : detection.Engine;
        lock (_gate)
        {
            _stats.ThreatsByEngine.TryGetValue(engine, out var count);
            _stats.ThreatsByEngine[engine] = count + 1;
            if (quarantined)
            {
                _stats.Quarantined++;
            }
            else
            {
                _stats.AlertsOnly++;
            }

            _stats.RecentEvents.Add(new GuardEvent
            {
                Timestamp = _clock(),
                Kind = "Threat",
                Engine = engine,
                RuleName = detection.RuleName,
                FileName = detection.FileName,
                Action = quarantined ? "Quarantined" : "AlertOnly"
            });
            _stats.TrimEvents();
            _dirty = true;
        }

        FlushIfNeeded();
    }

    /// <summary>记录一条自定义事件（如 U 盘接入）。</summary>
    public void RecordEvent(GuardEvent guardEvent)
    {
        ArgumentNullException.ThrowIfNull(guardEvent);
        lock (_gate)
        {
            _stats.RecentEvents.Add(guardEvent);
            _stats.TrimEvents();
            _dirty = true;
        }

        FlushIfNeeded();
    }

    /// <summary>周报是否到期。</summary>
    public bool IsDigestDue()
    {
        lock (_gate)
        {
            return IsDue(_stats, _clock());
        }
    }

    /// <summary>
    /// 到期的周报：返回报告并开始新周期（重置计数、记录本次生成时间）。
    /// 未到期返回 null。
    /// </summary>
    public GuardDigest? TryEmitDigest()
    {
        lock (_gate)
        {
            var now = _clock();
            if (!IsDue(_stats, now))
            {
                return null;
            }

            var digest = Build(_stats, now);
            _stats.LastDigestAt = now;
            _stats.Reset(now);
            _dirty = true;
            _store.Save(_stats);
            return digest;
        }
    }

    /// <summary>生成报告但**不**重置周期（界面"查看本周报告"用）。</summary>
    public GuardDigest BuildDigest()
    {
        lock (_gate)
        {
            return Build(_stats, _clock());
        }
    }

    /// <summary>一行状态描述（界面展示用）。</summary>
    public string DescribeState()
    {
        lock (_gate)
        {
            var threats = _stats.ThreatsByEngine.Values.Sum();
            var engines = _stats.ThreatsByEngine.Count == 0
                ? "无"
                : string.Join("、", _stats.ThreatsByEngine.Select(kv => $"{kv.Key} {kv.Value}"));
            return $"统计自 {_stats.PeriodStart:MM-dd HH:mm}｜扫描 {_stats.Scans} 次 / {_stats.FilesScanned} 个文件｜" +
                   $"U 盘 {_stats.UsbScans} 次｜威胁 {threats}（{engines}）｜" +
                   $"已隔离 {_stats.Quarantined}、仅告警 {_stats.AlertsOnly}";
        }
    }

    /// <summary>立即落盘。</summary>
    public void Flush()
    {
        lock (_gate)
        {
            if (!_dirty)
            {
                return;
            }

            _dirty = false;
            _store.Save(_stats);
        }
    }

    private void FlushIfNeeded()
    {
        // 每条事件都落盘的代价太高；每 8 条写一次，退出时 Dispose 会补写。
        lock (_gate)
        {
            if (!_dirty)
            {
                return;
            }

            _flushCounter++;
            if (_flushCounter < 8)
            {
                return;
            }

            _flushCounter = 0;
            _dirty = false;
            _store.Save(_stats);
        }
    }

    private int _flushCounter;

    private bool IsDue(GuardStats stats, DateTimeOffset now)
    {
        // 没有活动就没有报告：避免"刚装好就弹周报"。
        if (stats.Scans == 0 && stats.UsbScans == 0 && stats.ThreatsByEngine.Count == 0)
        {
            return false;
        }

        var reference = stats.LastDigestAt ?? stats.PeriodStart;
        return now - reference >= _digestInterval;
    }

    private GuardDigest Build(GuardStats stats, DateTimeOffset now) => new()
    {
        From = stats.PeriodStart,
        To = now,
        Scans = stats.Scans,
        FilesScanned = stats.FilesScanned,
        UsbScans = stats.UsbScans,
        TotalThreats = stats.ThreatsByEngine.Values.Sum(),
        Quarantined = stats.Quarantined,
        AlertsOnly = stats.AlertsOnly,
        Events = stats.RecentEvents.ToList()
    };

    public void Dispose() => Flush();
}
