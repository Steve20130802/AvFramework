using AvFramework.Core.Models;

namespace AvFramework.Core.Quarantine;

/// <summary>隔离区接口：移入、还原、删除、查询。</summary>
public interface IQuarantineService
{
    string QuarantineDirectory { get; }

    IReadOnlyList<QuarantineItem> GetItems();

    Task<QuarantineItem> QuarantineAsync(string filePath, Detection detection, CancellationToken cancellationToken = default);

    /// <summary>还原到原始路径；targetPath 为空时使用记录中的原始路径。</summary>
    Task<QuarantineItem?> RestoreAsync(string id, string? targetPath = null, CancellationToken cancellationToken = default);

    /// <summary>永久删除隔离副本（不改动原始位置，因为移入时已删除原文件）。</summary>
    Task<bool> DeleteAsync(string id, CancellationToken cancellationToken = default);
}
