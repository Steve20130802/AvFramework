namespace AvFramework.Core.Guard;

public sealed class UsbDriveEventArgs : EventArgs
{
    public string RootPath { get; init; } = "";
    public string DisplayName { get; init; } = "";
}

/// <summary>U 盘扫描完成事件（只告警、不自动处置）。</summary>
public sealed class UsbScanCompletedEventArgs : EventArgs
{
    public string RootPath { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public int FilesScanned { get; init; }

    /// <summary>检测到的威胁（仅告警，未自动隔离）。</summary>
    public IReadOnlyList<AvFramework.Core.Models.Detection> Threats { get; init; } =
        Array.Empty<AvFramework.Core.Models.Detection>();

    public bool HasThreats => Threats.Count > 0;
}

/// <summary>
/// U 盘接入监视：轮询可移动磁盘列表，发现新盘时触发事件，由上层决定怎么扫。
///
/// 为什么用轮询而不是 WMI 事件订阅：
/// 1. WMI 事件在部分精简系统/无管理员权限环境下不可用；
/// 2. 轮询 3 秒一次的开销可以忽略（只调 DriveInfo.GetDrives）；
/// 3. 可注入驱动器列表，便于单元测试（不依赖真实插入 U 盘）。
///
/// 安全边界：这里**只检测、只通知**，不自动处置。真正的扫描由调用方发起。
/// </summary>
public sealed class UsbDriveWatcher : IDisposable
{
    private readonly Func<IReadOnlyList<string>> _driveProvider;
    private readonly TimeSpan _pollInterval;
    private readonly HashSet<string> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    private Timer? _timer;
    private bool _disposed;

    public UsbDriveWatcher(
        Func<IReadOnlyList<string>>? driveProvider = null,
        TimeSpan? pollInterval = null)
    {
        _driveProvider = driveProvider ?? GetRemovableDrives;
        _pollInterval = pollInterval ?? TimeSpan.FromSeconds(3);
        if (_pollInterval < TimeSpan.FromSeconds(1))
        {
            _pollInterval = TimeSpan.FromSeconds(1);
        }
    }

    /// <summary>新插入的可移动磁盘。</summary>
    public event EventHandler<UsbDriveEventArgs>? DriveArrived;

    public bool IsRunning => _timer is not null;

    public IReadOnlyList<string> KnownDrives
    {
        get
        {
            lock (_gate)
            {
                return _known.ToList();
            }
        }
    }

    /// <summary>启动监视。启动时已插着的盘不会被当成"新插入"。</summary>
    public void Start()
    {
        if (_disposed)
        {
            throw new ObjectDisposedException(nameof(UsbDriveWatcher));
        }

        lock (_gate)
        {
            _known.Clear();
            foreach (var drive in _driveProvider())
            {
                _known.Add(drive);
            }
        }

        _timer ??= new Timer(_ => PollOnce(), null, _pollInterval, _pollInterval);
    }

    public void Stop()
    {
        var timer = _timer;
        _timer = null;
        timer?.Dispose();
    }

    /// <summary>手动轮询一次（测试与自检使用）。</summary>
    public void PollOnce()
    {
        if (_disposed)
        {
            return;
        }

        var current = new HashSet<string>(_driveProvider(), StringComparer.OrdinalIgnoreCase);
        var detected = new List<string>();
        lock (_gate)
        {
            foreach (var drive in current)
            {
                if (_known.Add(drive))
                {
                    detected.Add(drive);
                }
            }

            // 记录已拔出的盘：再次插入时应当重新触发（否则第二次插同一 U 盘就不会扫）。
            _known.RemoveWhere(drive => !current.Contains(drive));
        }

        foreach (var drive in detected)
        {
            DriveArrived?.Invoke(this, new UsbDriveEventArgs
            {
                RootPath = drive,
                DisplayName = SafeDisplayName(drive)
            });
        }
    }

    /// <summary>默认驱动器来源：仅"可移动且已就绪"的盘。</summary>
    public static IReadOnlyList<string> GetRemovableDrives()
    {
        var drives = new List<string>();
        DriveInfo[] all;
        try
        {
            all = DriveInfo.GetDrives();
        }
        catch
        {
            return drives;
        }

        foreach (var drive in all)
        {
            try
            {
                if (drive.DriveType == DriveType.Removable && drive.IsReady)
                {
                    drives.Add(drive.RootDirectory.FullName);
                }
            }
            catch
            {
                // 空读卡器、无权限的卷会抛异常，忽略即可。
            }
        }

        return drives;
    }

    private static string SafeDisplayName(string root)
    {
        try
        {
            var drive = new DriveInfo(root);
            var label = drive.IsReady ? drive.VolumeLabel : "";
            var size = drive.IsReady ? $"{drive.TotalSize / 1024.0 / 1024.0 / 1024.0:F1} GB" : "未知容量";
            return string.IsNullOrWhiteSpace(label) ? $"{root}（{size}）" : $"{label} {root}（{size}）";
        }
        catch
        {
            return root;
        }
    }

    public void Dispose()
    {
        _disposed = true;
        Stop();
    }
}
