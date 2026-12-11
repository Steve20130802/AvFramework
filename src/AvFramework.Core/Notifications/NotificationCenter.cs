using AvFramework.Core.Models;

namespace AvFramework.Core.Notifications;

/// <summary>
/// 通知策略中心（"火绒式安静"的核心）。
///
/// 解决的痛点：实时防护在拷贝大量文件、编译、解压时可能连续报出几十条告警，
/// 逐条弹窗会让用户直接关掉防护。这里用三层降噪：
/// 1. **合并**：时间窗内的告警攒成一条摘要；
/// 2. **限频**：每小时最多弹 N 条（默认 4 条），超出的并入下一条摘要；
/// 3. **免打扰**：全屏游戏/演示/锁屏时延后到退出后再提示，绝不打断。
///
/// 本类不依赖任何 UI 框架，界面通过 <see cref="Decide"/> 与
/// <see cref="TryTakeDue"/> 拉取要显示的内容，因此可以完整单测。
/// </summary>
public sealed class NotificationCenter
{
    /// <summary>待合并队列上限。超出时丢弃最旧的并计入"已压制"，防止内存增长。</summary>
    public const int MaxPending = 200;

    private readonly NotificationOptions _options;
    private readonly IFocusStateProvider _focus;
    private readonly Func<DateTimeOffset> _clock;

    private readonly object _gate = new();
    private readonly List<Detection> _pending = new();
    private readonly Queue<DateTimeOffset> _sent = new();

    private DateTimeOffset? _windowStart;
    private int _suppressedSinceLastBatch;
    private int _suppressedTotal;
    private int _emittedTotal;

    public NotificationCenter(
        NotificationOptions options,
        IFocusStateProvider? focus = null,
        Func<DateTimeOffset>? clock = null)
    {
        _options = options ?? new NotificationOptions();
        _focus = focus ?? new WindowsFocusStateProvider();
        _clock = clock ?? (() => DateTimeOffset.Now);
    }

    public NotificationOptions Options => _options;

    public int PendingCount
    {
        get
        {
            lock (_gate)
            {
                return _pending.Count;
            }
        }
    }

    /// <summary>累计被静默压制（完全没有提示）的条数。</summary>
    public int SuppressedTotal
    {
        get
        {
            lock (_gate)
            {
                return _suppressedTotal;
            }
        }
    }

    /// <summary>累计实际弹出的通知条数。</summary>
    public int EmittedTotal
    {
        get
        {
            lock (_gate)
            {
                return _emittedTotal;
            }
        }
    }

    public bool IsDoNotDisturb => _focus.IsDoNotDisturb();

    /// <summary>
    /// 对一条检测做打扰决策。若返回的 <see cref="NotificationDecision.Batch"/> 非空，
    /// 调用方应立即显示它；否则内容会在 <see cref="TryTakeDue"/> 中作为摘要出现。
    /// </summary>
    public NotificationDecision Decide(Detection detection) => Decide(detection, _clock());

    public NotificationDecision Decide(Detection detection, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(detection);

        lock (_gate)
        {
            if (_options.Verbosity == NotificationVerbosity.Silent)
            {
                _suppressedTotal++;
                _suppressedSinceLastBatch++;
                return NotificationDecision.Later("静默模式：只记录不提示");
            }

            if (detection.Severity < _options.MinSeverity)
            {
                _suppressedTotal++;
                _suppressedSinceLastBatch++;
                return NotificationDecision.Later($"低于最低提示级别（{_options.MinSeverity}）");
            }

            if (_options.SuppressWhenFullScreen && _focus.IsDoNotDisturb())
            {
                AddPending(detection, now);
                return NotificationDecision.Later("全屏/演示中：已延后到退出后提示");
            }

            var immediate = _options.Verbosity == NotificationVerbosity.Verbose ||
                            (_options.Verbosity == NotificationVerbosity.Normal &&
                             detection.Severity >= ThreatSeverity.High);

            if (immediate)
            {
                if (_options.Verbosity == NotificationVerbosity.Verbose || TryConsumeBudget(now))
                {
                    _emittedTotal++;
                    return new NotificationDecision
                    {
                        ShouldNotifyNow = true,
                        Reason = _options.Verbosity == NotificationVerbosity.Verbose ? "详细模式：立即提示" : "高危威胁：立即提示",
                        Batch = new NotificationBatch
                        {
                            Items = new[] { detection },
                            Immediate = true,
                            SuppressedBefore = TakeSuppressedCount()
                        }
                    };
                }

                // 超出每小时上限：不丢，并入摘要。
                AddPending(detection, now);
                return NotificationDecision.Later("已达每小时提示上限：并入摘要");
            }

            AddPending(detection, now);
            return NotificationDecision.Later("已合并到摘要");
        }
    }

    /// <summary>
    /// 取出到期的合并摘要；没有则返回 null。界面用定时器周期调用。
    /// </summary>
    public NotificationBatch? TryTakeDue() => TryTakeDue(_clock());

    public NotificationBatch? TryTakeDue(DateTimeOffset now)
    {
        lock (_gate)
        {
            if (_pending.Count == 0)
            {
                _windowStart = null;
                return null;
            }

            if (_options.Verbosity == NotificationVerbosity.Silent)
            {
                _suppressedTotal += _pending.Count;
                _pending.Clear();
                _windowStart = null;
                return null;
            }

            if (_windowStart is { } start &&
                (now - start).TotalMilliseconds < _options.CoalesceWindowMs)
            {
                return null;
            }

            if (_options.SuppressWhenFullScreen && _focus.IsDoNotDisturb())
            {
                return null;
            }

            if (!TryConsumeBudget(now))
            {
                return null;
            }

            var batch = new NotificationBatch
            {
                Items = _pending.ToList(),
                Immediate = false,
                SuppressedBefore = TakeSuppressedCount()
            };

            _pending.Clear();
            _windowStart = null;
            _emittedTotal++;
            return batch;
        }
    }

    /// <summary>重置全部状态（停止/重启实时防护时调用）。</summary>
    public void Reset()
    {
        lock (_gate)
        {
            _pending.Clear();
            _sent.Clear();
            _windowStart = null;
            _suppressedSinceLastBatch = 0;
            _suppressedTotal = 0;
            _emittedTotal = 0;
        }
    }

    /// <summary>供界面显示当前策略状态的一行说明。</summary>
    public string DescribeState()
    {
        var verbosity = _options.Verbosity switch
        {
            NotificationVerbosity.Silent => "静默（不弹窗）",
            NotificationVerbosity.Quiet => "安静（合并 + 限频）",
            NotificationVerbosity.Normal => "普通（高危立即提示）",
            _ => "详细（逐条提示）"
        };

        int sentThisHour;
        int pending;
        lock (_gate)
        {
            var cutoff = _clock().AddHours(-1);
            sentThisHour = _sent.Count(t => t >= cutoff);
            pending = _pending.Count;
        }

        var dnd = _options.SuppressWhenFullScreen && _focus.IsDoNotDisturb();
        return $"打扰级别：{verbosity}｜全屏免打扰：{(_options.SuppressWhenFullScreen ? "开" : "关")}" +
               $"｜当前{(dnd ? "处于免打扰（全屏/演示）" : "可以提示")}" +
               $"｜待合并 {pending} 条｜近一小时提示 {sentThisHour}/{_options.MaxNotificationsPerHour} 条";
    }

    private void AddPending(Detection detection, DateTimeOffset now)
    {
        // 同一文件同一规则重复触发时只保留一条，避免摘要被同一个文件刷屏。
        var existing = _pending.FindIndex(p =>
            string.Equals(p.FilePath, detection.FilePath, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(p.RuleId, detection.RuleId, StringComparison.Ordinal));
        if (existing >= 0)
        {
            _pending[existing] = detection;
            return;
        }

        if (_pending.Count >= MaxPending)
        {
            _pending.RemoveAt(0);
            _suppressedTotal++;
            _suppressedSinceLastBatch++;
        }

        _pending.Add(detection);
        _windowStart ??= now;
    }

    private int TakeSuppressedCount()
    {
        var count = _suppressedSinceLastBatch;
        _suppressedSinceLastBatch = 0;
        return count;
    }

    private bool TryConsumeBudget(DateTimeOffset now)
    {
        if (_options.Verbosity == NotificationVerbosity.Verbose)
        {
            return true;
        }

        var cutoff = now.AddHours(-1);
        while (_sent.Count > 0 && _sent.Peek() < cutoff)
        {
            _sent.Dequeue();
        }

        if (_sent.Count >= _options.MaxNotificationsPerHour)
        {
            return false;
        }

        _sent.Enqueue(now);
        return true;
    }
}
