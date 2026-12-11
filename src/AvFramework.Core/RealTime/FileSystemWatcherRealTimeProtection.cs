using AvFramework.Core.Logging;
using AvFramework.Core.Models;
using AvFramework.Core.Quarantine;
using AvFramework.Core.Scanning;

namespace AvFramework.Core.RealTime;

/// <summary>
/// 基于 FileSystemWatcher 的实时防护实现（“自动防护”）。
/// 监听目录中的新增/修改/重命名事件，防抖后调用 IFileAnalyzer 分析，默认自动隔离。
///
/// 低内存设计：
/// 1. 分析任务受 <see cref="Settings.MaxConcurrentAnalyzes"/> 限流，避免同时把大量大文件读入内存；
/// 2. 防抖表与“已隔离”集合在上限内定期清理，不会随运行时间无限增长；
/// 3. 底层分析器为流式匹配，单个文件的内存占用与文件大小无关。
///
/// 注意：内核级拦截（写入前阻断）需接入 minifilter 驱动，这里只能在写入后发现。
/// </summary>
public sealed class FileSystemWatcherRealTimeProtection : IRealTimeProtection
{
    private readonly IReadOnlyList<IFileAnalyzer> _analyzers;
    private readonly IQuarantineService? _quarantine;
    private readonly IAppLogger? _logger;
    private readonly RealTimeSettings _settings;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Dictionary<string, DateTime> _debounce = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>已被本服务隔离的路径，防止“隔离触发 Changed 事件 -> 再隔离”的循环。</summary>
    private readonly HashSet<string> _quarantined = new(StringComparer.OrdinalIgnoreCase);

    private readonly object _gate = new();
    private readonly SemaphoreSlim _concurrency;

    private List<string> _paths = new();

    public bool IsRunning { get; private set; }
    public IReadOnlyList<string> WatchedPaths => _paths;

    public RealTimeSettings Settings => _settings;

    public event EventHandler<RealTimeThreatEventArgs>? ThreatDetected;

    public FileSystemWatcherRealTimeProtection(
        IEnumerable<IFileAnalyzer> analyzers,
        IQuarantineService? quarantine = null,
        IAppLogger? logger = null,
        RealTimeSettings? settings = null)
    {
        _analyzers = analyzers.ToList();
        _quarantine = quarantine;
        _logger = logger;
        _settings = settings ?? new RealTimeSettings();
        _concurrency = new SemaphoreSlim(Math.Max(1, _settings.MaxConcurrentAnalyzes));
    }

    public void Start(IEnumerable<string> paths, bool? autoQuarantine = null)
    {
        Stop();

        if (autoQuarantine.HasValue)
        {
            _settings.AutoQuarantine = autoQuarantine.Value;
        }

        _paths = paths
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Where(Directory.Exists)
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        lock (_gate)
        {
            _debounce.Clear();
            _quarantined.Clear();
        }

        foreach (var path in _paths)
        {
            try
            {
                var watcher = new FileSystemWatcher(path)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024
                };
                watcher.Created += (_, e) => OnFileEvent(e.FullPath);
                watcher.Changed += (_, e) => OnFileEvent(e.FullPath);
                watcher.Renamed += (_, e) => OnFileEvent(e.FullPath);
                watcher.Error += (_, e) =>
                    _logger?.Log(LogCategory.RealTime, "ERROR", "文件监控错误：" + e.GetException().Message);
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                _logger?.Log(LogCategory.RealTime, "ERROR", $"无法监控目录 {path}：{ex.Message}");
            }
        }

        IsRunning = _watchers.Count > 0;
        _logger?.Log(LogCategory.RealTime, "INFO",
            $"实时防护启动：监控 {_watchers.Count} 个目录，自动隔离={_settings.AutoQuarantine}，" +
            $"并发分析上限={_settings.MaxConcurrentAnalyzes}");
    }

    public void Stop()
    {
        if (_watchers.Count > 0)
        {
            foreach (var watcher in _watchers)
            {
                try
                {
                    watcher.EnableRaisingEvents = false;
                    watcher.Dispose();
                }
                catch
                {
                    // 停止失败不影响后续清理。
                }
            }

            _watchers.Clear();
        }

        if (IsRunning)
        {
            _logger?.Log(LogCategory.RealTime, "INFO", "实时防护已停止");
        }

        IsRunning = false;
    }

    private void OnFileEvent(string path)
    {
        if (!IsRunning || string.IsNullOrEmpty(path))
        {
            return;
        }

        // 自身数据目录（特征库/隔离区/日志）必须排除：
        // 特征库文件本身包含演示规则字符串，监视它会导致"写入规则→发现威胁"的自我告警循环。
        if (_settings.IsExcluded(path))
        {
            return;
        }

        if (!ShouldProcess(path))
        {
            return;
        }

        // 有界并发：超过上限的事件直接丢弃（防抖已在上面过滤掉绝大多数重复事件），
        // 避免瞬时大量文件把内存撑爆。
        if (!_concurrency.Wait(0))
        {
            _logger?.Log(LogCategory.RealTime, "WARN",
                "实时分析队列已满，跳过本次事件（可通过 MaxConcurrentAnalyzes 调整）", path);
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await AnalyzeAsync(path, _settings.AutoQuarantine).ConfigureAwait(false);
            }
            finally
            {
                _concurrency.Release();
            }
        });
    }

    private bool ShouldProcess(string path)
    {
        var now = DateTime.UtcNow;
        lock (_gate)
        {
            if (_quarantined.Contains(path))
            {
                return false;
            }

            if (_debounce.TryGetValue(path, out var last) &&
                (now - last).TotalMilliseconds < _settings.DebounceMs)
            {
                return false;
            }

            _debounce[path] = now;

            // 上限内定期清理：移除早已过防抖窗口的条目，避免字典无限增长。
            if (_debounce.Count > _settings.MaxDebounceEntries)
            {
                var cutoff = now.AddMilliseconds(-_settings.DebounceMs * 4);
                var stale = _debounce.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList();
                foreach (var key in stale)
                {
                    _debounce.Remove(key);
                }

                // 极端情况下仍然超限（例如瞬间产生海量不同路径），直接清空重新开始。
                if (_debounce.Count > _settings.MaxDebounceEntries)
                {
                    _debounce.Clear();
                    _debounce[path] = now;
                }
            }

            if (_quarantined.Count > _settings.MaxDebounceEntries)
            {
                _quarantined.Clear();
            }

            return true;
        }
    }

    private async Task AnalyzeAsync(string path, bool autoQuarantine)
    {
        try
        {
            // 文件可能仍在写入，做有限次重试。
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (!File.Exists(path))
                {
                    await Task.Delay(150).ConfigureAwait(false);
                    continue;
                }

                var info = new FileInfo(path);
                if (info.Length == 0)
                {
                    await Task.Delay(150).ConfigureAwait(false);
                    continue;
                }

                foreach (var analyzer in _analyzers)
                {
                    var detection = await analyzer.AnalyzeAsync(path, CancellationToken.None).ConfigureAwait(false);
                    if (detection is null)
                    {
                        continue;
                    }

                    var quarantined = false;
                    if (autoQuarantine && _quarantine is not null)
                    {
                        // 置信度门控：只有"确定性"结论（签名命中、高置信度云端共识）才允许自动处置。
                        // 启发式评分默认只告警——统计型判断直接删/移文件等于把误报变成数据丢失。
                        if (!detection.AutoQuarantineAllowed)
                        {
                            _logger?.Log(LogCategory.RealTime, "WARN",
                                $"发现可疑文件（{detection.Engine} 引擎，置信度不足以自动处置），仅告警：{path}", path);
                        }
                        // 安全保护：演示特征库不得对真实目录自动隔离。
                        // 只允许在受控目录内自动隔离；其他位置仅告警，由用户手动处理。
                        else if (!_settings.IsAutoQuarantineAllowed(path))
                        {
                            _logger?.Log(LogCategory.RealTime, "WARN",
                                $"发现威胁但不在受控目录内，已跳过自动隔离（仅告警）：{path}", path);
                        }
                        else
                        {
                            try
                            {
                                await _quarantine.QuarantineAsync(path, detection).ConfigureAwait(false);
                                quarantined = true;

                                // 记下已隔离路径，防止它再次触发事件而被重复分析。
                                lock (_gate)
                                {
                                    _quarantined.Add(path);
                                }
                            }
                            catch (Exception ex)
                            {
                                _logger?.Log(LogCategory.RealTime, "ERROR", $"自动隔离失败：{ex.Message}", path);
                            }
                        }
                    }

                    _logger?.Log(LogCategory.RealTime, "WARN",
                        $"实时防护发现威胁：{detection.RuleName} @ {path}" + (quarantined ? "（已隔离）" : ""), path);

                    ThreatDetected?.Invoke(this, new RealTimeThreatEventArgs
                    {
                        FilePath = path,
                        Detection = detection,
                        Quarantined = quarantined
                    });
                    return;
                }

                return;
            }
        }
        catch (IOException)
        {
            // 文件被占用，忽略本次事件。
        }
        catch (UnauthorizedAccessException)
        {
            // 无权限读取，忽略。
        }
        catch (Exception ex)
        {
            _logger?.Log(LogCategory.RealTime, "ERROR", $"实时分析失败：{path} -> {ex.Message}", path);
        }
    }

    public void Dispose()
    {
        Stop();
        _concurrency.Dispose();
    }
}
