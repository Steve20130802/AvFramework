using AvFramework.Core.Models;

namespace AvFramework.Core.Scanning;

/// <summary>扫描引擎接口。</summary>
public interface IScanEngine
{
    /// <summary>进度事件，可能在后台线程触发，界面需自行切回 UI 线程。</summary>
    event EventHandler<ScanProgress>? ProgressChanged;

    /// <summary>执行扫描，支持通过 CancellationToken 中断。</summary>
    Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default);
}
