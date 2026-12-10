using AvFramework.Core.Models;

namespace AvFramework.Core.RealTime;

/// <summary>实时防护事件参数。</summary>
public sealed class RealTimeThreatEventArgs : EventArgs
{
    public string FilePath { get; init; } = "";
    public Detection Detection { get; init; } = new();
    public bool Quarantined { get; init; }
}

/// <summary>
/// 实时防护接入口。当前实现基于 FileSystemWatcher（用户态监控），
/// 生产级方案应接入内核文件系统微过滤驱动（minifilter），上层事件模型可保持不变。
/// </summary>
public interface IRealTimeProtection : IDisposable
{
    bool IsRunning { get; }
    IReadOnlyList<string> WatchedPaths { get; }

    /// <summary>当前生效的防护参数（自动隔离、并发上限等）。</summary>
    RealTimeSettings Settings { get; }

    event EventHandler<RealTimeThreatEventArgs>? ThreatDetected;

    /// <summary>
    /// 启动防护。<paramref name="autoQuarantine"/> 为 null 时沿用 <see cref="Settings"/> 中的设置，
    /// 传入布尔值则覆盖本次启动的设置。
    /// </summary>
    void Start(IEnumerable<string> paths, bool? autoQuarantine = null);

    void Stop();
}
