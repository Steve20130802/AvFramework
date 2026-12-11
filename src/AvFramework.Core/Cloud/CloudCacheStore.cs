using System.Text.Json;
using System.Text.Json.Serialization;

namespace AvFramework.Core.Cloud;

/// <summary>一条云端查证缓存。只保存哈希与结论，不保存文件名/路径。</summary>
public sealed class CloudCacheEntry
{
    public string Sha256 { get; set; } = "";
    public CloudVerdictStatus Status { get; set; }
    public int Positives { get; set; }
    public int TotalEngines { get; set; }
    public string? ThreatName { get; set; }
    public DateTimeOffset CheckedAt { get; set; }

    /// <summary>本条缓存的生存时长（小时）。未知样本用较短 TTL，避免长期漏判。</summary>
    public int TtlHours { get; set; } = 168;

    public List<string> Sources { get; set; } = new();
}

/// <summary>
/// 云端结论缓存：避免同一文件重复消耗第三方 API 配额，并在断网时仍能给出上次结论。
///
/// 落地为 JSON（与特征库一致），写入使用"临时文件 + 覆盖移动"，
/// 缓存损坏时静默回退为空缓存——缓存是加速手段，不应该影响主流程。
/// </summary>
public sealed class CloudCacheStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly Dictionary<string, CloudCacheEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();
    private readonly int _maxEntries;
    private int _dirty;

    public string FilePath { get; }

    public CloudCacheStore(string filePath, int maxEntries = 20_000)
    {
        FilePath = filePath;
        _maxEntries = Math.Max(100, maxEntries);
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    public bool TryGet(string sha256, DateTimeOffset now, out CloudCacheEntry entry)
    {
        lock (_gate)
        {
            if (_entries.TryGetValue(sha256, out var found))
            {
                var age = now - found.CheckedAt;
                if (age >= TimeSpan.Zero && age.TotalHours <= found.TtlHours)
                {
                    entry = found;
                    return true;
                }

                _entries.Remove(sha256);
            }
        }

        entry = null!;
        return false;
    }

    public void Set(CloudCacheEntry entry)
    {
        if (string.IsNullOrWhiteSpace(entry.Sha256))
        {
            return;
        }

        lock (_gate)
        {
            _entries[entry.Sha256] = entry;
            if (_entries.Count > _maxEntries)
            {
                // 按时间淘汰最旧的 10%，保证缓存不会无限增长。
                var removeCount = Math.Max(1, _maxEntries / 10);
                foreach (var key in _entries.Values
                             .OrderBy(e => e.CheckedAt)
                             .Take(removeCount)
                             .Select(e => e.Sha256)
                             .ToList())
                {
                    _entries.Remove(key);
                }
            }

            _dirty++;
        }

        // 每 32 次写入落盘一次，避免频繁 I/O 打断扫描。
        if (_dirty >= 32)
        {
            Flush();
        }
    }

    public void Load()
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return;
            }

            var json = File.ReadAllText(FilePath);
            var entries = JsonSerializer.Deserialize<List<CloudCacheEntry>>(json, JsonOptions);
            if (entries is null)
            {
                return;
            }

            lock (_gate)
            {
                _entries.Clear();
                foreach (var entry in entries)
                {
                    if (!string.IsNullOrWhiteSpace(entry.Sha256))
                    {
                        _entries[entry.Sha256] = entry;
                    }
                }
            }
        }
        catch
        {
            // 缓存损坏不影响主流程。
        }
    }

    public void Flush()
    {
        List<CloudCacheEntry> snapshot;
        lock (_gate)
        {
            _dirty = 0;
            snapshot = _entries.Values.ToList();
        }

        try
        {
            var directory = Path.GetDirectoryName(FilePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var temp = FilePath + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(snapshot, JsonOptions));
            File.Move(temp, FilePath, overwrite: true);
        }
        catch
        {
            // 落盘失败不影响内存缓存的有效性。
        }
    }
}
