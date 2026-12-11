namespace AvFramework.Core.RealTime;

/// <summary>
/// 实时防护（自动防护）的可调参数。默认值偏向“低内存、低打扰”。
/// </summary>
public sealed class RealTimeSettings
{
    /// <summary>发现威胁后是否自动隔离。默认开启，界面可关闭。</summary>
    public bool AutoQuarantine { get; set; } = true;

    /// <summary>同时进行的文件分析上限。限制并发是控制内存峰值最有效的手段。</summary>
    public int MaxConcurrentAnalyzes { get; set; } = Math.Clamp(Environment.ProcessorCount / 2, 1, 4);

    /// <summary>同一文件在该时间窗口内的重复事件会被忽略（合并读写产生的多个事件）。</summary>
    public int DebounceMs { get; set; } = 800;

    /// <summary>防抖表条目上限，超过后清理过期条目，保证内存不随运行时间增长。</summary>
    public int MaxDebounceEntries { get; set; } = 4096;

    /// <summary>
    /// 自动隔离是否限制在受控演示目录内。
    ///
    /// **默认开启，这是安全默认值**：本项目内置的是演示特征库，若对真实用户目录
    /// （下载/文档/软件缓存等）自动隔离，会误伤真实文件。设为 true 时，
    /// 只有位于 <see cref="AllowedQuarantineRoots"/> 之下的文件才会被自动隔离；
    /// 其他位置**仅告警、不隔离**，交由用户判断。
    /// </summary>
    public bool AutoQuarantineOnlyInAllowedRoots { get; set; } = true;

    /// <summary>允许自动隔离的目录白名单（绝对路径）。为空表示不允许任何自动隔离。</summary>
    public List<string> AllowedQuarantineRoots { get; set; } = new();

    /// <summary>
    /// 永不扫描/告警的目录（自身数据目录）。
    ///
    /// 关键修复：特征库文件 <c>signatures.json</c> 本身就包含演示规则字符串，
    /// 若被实时防护监视，每次写入规则都会触发一次“发现威胁”，形成自我告警的死循环。
    /// 因此数据目录（特征库、隔离区、日志）必须始终排除在监控之外。
    /// </summary>
    public List<string> ExcludedPaths { get; set; } = new();

    /// <summary>返回 true 表示该路径应被忽略（位于排除目录内）。</summary>
    public bool IsExcluded(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || ExcludedPaths.Count == 0)
        {
            return false;
        }

        string full;
        try
        {
            full = Path.GetFullPath(filePath);
        }
        catch
        {
            return false;
        }

        foreach (var excluded in ExcludedPaths)
        {
            if (string.IsNullOrWhiteSpace(excluded))
            {
                continue;
            }

            string fullExcluded;
            try
            {
                fullExcluded = Path.GetFullPath(excluded).TrimEnd(Path.DirectorySeparatorChar);
            }
            catch
            {
                continue;
            }

            if (full.StartsWith(fullExcluded + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(full, fullExcluded, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>判断某路径是否允许被自动隔离。</summary>
    public bool IsAutoQuarantineAllowed(string filePath)
    {
        if (!AutoQuarantineOnlyInAllowedRoots)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(filePath) || AllowedQuarantineRoots.Count == 0)
        {
            return false;
        }

        string full;
        try
        {
            full = Path.GetFullPath(filePath);
        }
        catch
        {
            return false;
        }

        foreach (var root in AllowedQuarantineRoots)
        {
            if (string.IsNullOrWhiteSpace(root))
            {
                continue;
            }

            string fullRoot;
            try
            {
                fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
            }
            catch
            {
                continue;
            }

            if (full.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(full, fullRoot, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public RealTimeSettings Clone() => new()
    {
        AutoQuarantine = AutoQuarantine,
        MaxConcurrentAnalyzes = MaxConcurrentAnalyzes,
        DebounceMs = DebounceMs,
        MaxDebounceEntries = MaxDebounceEntries,
        AutoQuarantineOnlyInAllowedRoots = AutoQuarantineOnlyInAllowedRoots,
        AllowedQuarantineRoots = new List<string>(AllowedQuarantineRoots),
        ExcludedPaths = new List<string>(ExcludedPaths)
    };

    /// <summary>把来自配置的值收敛到安全范围，避免非法配置导致 0 并发或无限缓存。</summary>
    public void Normalize()
    {
        MaxConcurrentAnalyzes = Math.Clamp(MaxConcurrentAnalyzes, 1, 64);
        DebounceMs = Math.Clamp(DebounceMs, 0, 60_000);
        MaxDebounceEntries = Math.Clamp(MaxDebounceEntries, 64, 1_000_000);
    }
}
