using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using AvFramework.Core.Logging;
using AvFramework.Core.Models;

namespace AvFramework.Core.Quarantine;

/// <summary>
/// 文件隔离区实现：
/// 1. 将文件字节做简单 XOR 混淆后写入隔离目录（.qtn），避免被误双击执行；
/// 2. 删除原文件；
/// 3. 元数据写入 index.json，支持还原与永久删除。
/// 说明：XOR 只是演示级保护，生产环境应使用系统 DPAPI/证书加密并做完整性校验。
/// </summary>
public sealed class QuarantineService : IQuarantineService
{
    private const byte XorKey = 0x5A;
    private const string IndexFileName = "index.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly object _gate = new();
    private readonly List<QuarantineItem> _items = new();
    private readonly string _indexPath;
    private readonly IAppLogger? _logger;

    public string QuarantineDirectory { get; }

    public QuarantineService(string quarantineDirectory, IAppLogger? logger = null)
    {
        QuarantineDirectory = quarantineDirectory;
        Directory.CreateDirectory(quarantineDirectory);
        _indexPath = Path.Combine(quarantineDirectory, IndexFileName);
        _logger = logger;
        LoadIndex();
    }

    public IReadOnlyList<QuarantineItem> GetItems()
    {
        lock (_gate)
        {
            return _items
                .OrderByDescending(i => i.QuarantinedAt)
                .Select(Clone)
                .ToList();
        }
    }

    public Task<QuarantineItem> QuarantineAsync(
        string filePath,
        Detection detection,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            var fullPath = Path.GetFullPath(filePath);
            var bytes = File.ReadAllBytes(fullPath);
            var sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

            var id = DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8];
            var storedFile = id + ".qtn";
            var storedPath = Path.Combine(QuarantineDirectory, storedFile);

            File.WriteAllBytes(storedPath, Obfuscate(bytes));

            lock (_gate)
            {
                try
                {
                    File.Delete(fullPath);
                }
                catch
                {
                    // 原文件无法删除时回滚隔离副本，避免出现“两份文件”。
                    TryDelete(storedPath);
                    throw;
                }

                var item = new QuarantineItem
                {
                    Id = id,
                    OriginalPath = fullPath,
                    FileName = Path.GetFileName(fullPath),
                    StoredFile = storedFile,
                    Size = bytes.Length,
                    Sha256 = sha256,
                    ThreatName = detection.RuleName,
                    RuleId = detection.RuleId,
                    Severity = detection.Severity,
                    QuarantinedAt = DateTimeOffset.Now,
                    Status = QuarantineStatus.Quarantined
                };

                _items.Add(item);
                SaveIndex();
                _logger?.Log(LogCategory.Quarantine, "WARN",
                    $"已隔离：{item.FileName}（{detection.RuleName}）<- {fullPath}", fullPath);
                return Clone(item);
            }
        }, cancellationToken);
    }

    public Task<QuarantineItem?> RestoreAsync(
        string id,
        string? targetPath = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            lock (_gate)
            {
                var item = _items.FirstOrDefault(i => i.Id == id && i.Status == QuarantineStatus.Quarantined);
                if (item is null)
                {
                    return null;
                }

                var storedPath = Path.Combine(QuarantineDirectory, item.StoredFile);
                if (!File.Exists(storedPath))
                {
                    throw new FileNotFoundException("隔离文件不存在", storedPath);
                }

                var bytes = Obfuscate(File.ReadAllBytes(storedPath));
                var target = string.IsNullOrWhiteSpace(targetPath) ? item.OriginalPath : Path.GetFullPath(targetPath);
                if (File.Exists(target))
                {
                    target = MakeUniquePath(target);
                }

                var directory = Path.GetDirectoryName(target);
                if (!string.IsNullOrEmpty(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                File.WriteAllBytes(target, bytes);
                TryDelete(storedPath);

                item.Status = QuarantineStatus.Restored;
                item.RestoredPath = target;
                item.StatusChangedAt = DateTimeOffset.Now;
                SaveIndex();
                _logger?.Log(LogCategory.Quarantine, "INFO", $"已还原隔离项：{item.FileName} -> {target}", target);
                return Clone(item);
            }
        }, cancellationToken);
    }

    public Task<bool> DeleteAsync(string id, CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            lock (_gate)
            {
                var item = _items.FirstOrDefault(i => i.Id == id && i.Status == QuarantineStatus.Quarantined);
                if (item is null)
                {
                    return false;
                }

                TryDelete(Path.Combine(QuarantineDirectory, item.StoredFile));
                item.Status = QuarantineStatus.Deleted;
                item.StatusChangedAt = DateTimeOffset.Now;
                SaveIndex();
                _logger?.Log(LogCategory.Quarantine, "INFO", $"已永久删除隔离项：{item.FileName}", item.OriginalPath);
                return true;
            }
        }, cancellationToken);
    }

    private void LoadIndex()
    {
        try
        {
            if (!File.Exists(_indexPath))
            {
                return;
            }

            var json = File.ReadAllText(_indexPath);
            var list = JsonSerializer.Deserialize<List<QuarantineItem>>(json, JsonOptions);
            if (list is not null)
            {
                _items.AddRange(list);
            }
        }
        catch (Exception ex)
        {
            _logger?.Log(LogCategory.System, "ERROR", "隔离索引加载失败：" + ex.Message);
        }
    }

    private void SaveIndex()
    {
        var json = JsonSerializer.Serialize(_items, JsonOptions);
        var tmp = _indexPath + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, _indexPath, overwrite: true);
    }

    private static byte[] Obfuscate(byte[] bytes)
    {
        var result = new byte[bytes.Length];
        for (var i = 0; i < bytes.Length; i++)
        {
            result[i] = (byte)(bytes[i] ^ XorKey);
        }
        return result;
    }

    private static string MakeUniquePath(string path)
    {
        var directory = Path.GetDirectoryName(path) ?? "";
        var name = Path.GetFileNameWithoutExtension(path);
        var extension = Path.GetExtension(path);

        for (var i = 1; i < 1000; i++)
        {
            var candidate = Path.Combine(directory, $"{name} (restored{(i == 1 ? "" : " " + i)}){extension}");
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }

        return Path.Combine(directory, $"{name} (restored-{Guid.NewGuid():N}){extension}");
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // 清理失败交给后续人工处理。
        }
    }

    private static QuarantineItem Clone(QuarantineItem item) => new()
    {
        Id = item.Id,
        OriginalPath = item.OriginalPath,
        FileName = item.FileName,
        StoredFile = item.StoredFile,
        Size = item.Size,
        Sha256 = item.Sha256,
        ThreatName = item.ThreatName,
        RuleId = item.RuleId,
        Severity = item.Severity,
        QuarantinedAt = item.QuarantinedAt,
        Status = item.Status,
        StatusChangedAt = item.StatusChangedAt,
        RestoredPath = item.RestoredPath
    };
}
